#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ecc_rsa_attack.py

针对 ECC 坐标参与 RSA 素因子构造的 CTF 分析工具。

当前内置的核心攻击：
    N = x * y
    y^2 = x^3 + a*x + b (mod P)

推出：
    x^5 + a*x^3 + b*x^2 - N^2 = 0 (mod P)

在有限域 GF(P) 上分解该多项式，提取 x，再令 y=N/x。

依赖：
    sympy（你现有环境已安装）

其余均使用 Python 标准库；不需要 fastecdsa、ecdsa、gmpy2 或 SageMath。
"""

import argparse
import re
import sys
from math import gcd

from sympy import Poly, Symbol, factor_list, isprime


ALIASES = {
    "p": ("ecccurveprime", "curveprime", "fieldprime", "fieldp"),
    "a": ("curvea", "a"),
    "b": ("curveb", "b"),
    "n": ("pq", "modulo", "n", "rsaN".lower()),
    "e": ("e", "rsae"),
    "qx": ("qx", "publickeyx", "x", "gx_public"),
    "qy": ("qy", "publickeyy", "y", "gy_public"),
    "gx": ("gx", "basex"),
    "gy": ("gy", "basey"),
    "ciphertext": ("ciphertext", "c"),
}

# 终端输出：不依赖额外彩色输出库
class C:
    RESET = "\\033[0m"
    GREEN = "\\033[92m"
    RED = "\\033[91m"
    YELLOW = "\\033[93m"
    CYAN = "\\033[96m"
    BOLD = "\\033[1m"


def log(tag, message, color=""):
    print(f"{color}[{tag}]{C.RESET} {message}")


def banner():
    print(C.CYAN + C.BOLD + r"""
   ______  ______ ______      ____  _____  ___
  / __/ / / / __// __/ /     / __ \/ ___/ / _ \
 / _// /_/ / _/ / _// /__   / /_/ / /__  / ___/
/___/\\____/___/___/____/   \\____/\\___/ /_/
""" + C.RESET)
    print(C.BOLD + "        ECC -> RSA Factor Recovery Tool" + C.RESET)
    print("        CTF helper | SymPy + Python stdlib")
    print("-" * 58)


def prompt_int(label, default=None, required=True):
    while True:
        suffix = " [可留空]" if not required else ""
        raw = input(f"{C.CYAN}[?]{C.RESET} {label}{suffix}: ").strip()
        if not raw:
            if default is not None:
                return default
            if not required:
                return None
            log("!", "该参数不能为空", C.YELLOW)
            continue
        try:
            return parse_int(raw)
        except ValueError:
            log("!", "格式错误，请输入十进制或 0x 开头的十六进制整数", C.YELLOW)


def prompt_file_data():
    while True:
        path = input(f"{C.CYAN}[?]{C.RESET} TXT 参数文件路径: ").strip().strip('"')
        try:
            data = load_text_file(path)
            if not data:
                log("!", "没有从文件中解析到参数", C.YELLOW)
                continue
            log("+", f"成功读取参数文件: {path}", C.GREEN)
            return data
        except OSError as exc:
            log("!", f"文件读取失败: {exc}", C.RED)


def interactive_config():
    banner()
    print(f"{C.GREEN}[1]{C.RESET} 从 TXT 文件读取参数")
    print(f"{C.GREEN}[2]{C.RESET} 手动输入参数")
    print(f"{C.RED}[0]{C.RESET} 退出")
    print("-" * 58)

    while True:
        choice = input(f"{C.CYAN}[?]{C.RESET} 请选择模式 [1/2/0]: ").strip()
        if choice in ("0", "1", "2"):
            break
        log("!", "无效选项", C.YELLOW)

    if choice == "0":
        log("*", "Bye.")
        return None

    if choice == "1":
        data = prompt_file_data()
        return {
            "N": get_value(data, "n"),
            "e": get_value(data, "e"),
            "P": get_value(data, "p"),
            "a": get_value(data, "a"),
            "b": get_value(data, "b"),
            "qx": get_value(data, "qx", required=False),
            "qy": get_value(data, "qy", required=False),
            "ciphertext": get_value(data, "ciphertext", required=False),
        }

    print("\\n" + C.BOLD + "[*] 输入 RSA 参数" + C.RESET)
    N = prompt_int("RSA N")
    e = prompt_int("RSA e", default=65537)
    print("\\n" + C.BOLD + "[*] 输入 ECC 曲线参数" + C.RESET)
    P = prompt_int("ECC field prime P")
    a = prompt_int("Curve a")
    b = prompt_int("Curve b")
    print("\\n" + C.BOLD + "[*] ECC 公钥坐标（未知可直接回车）" + C.RESET)
    qx = prompt_int("Qx", required=False)
    qy = prompt_int("Qy", required=False)
    ciphertext = prompt_int("Ciphertext（未知可直接回车）", required=False)

    return {
        "N": N, "e": e, "P": P, "a": a, "b": b,
        "qx": qx, "qy": qy, "ciphertext": ciphertext,
    }


def run_attack(config):
    N, e = config["N"], config["e"]
    P, a, b = config["P"], config["a"], config["b"]
    qx, qy = config.get("qx"), config.get("qy")
    ciphertext = config.get("ciphertext")

    log("*", "开始参数检查...")
    if P <= 2 or not isprime(P):
        raise ValueError("ECC field modulus P 必须是素数")
    if N <= 0 or e <= 1:
        raise ValueError("N 或 e 参数无效")
    log("+", "参数格式检查通过", C.GREEN)

    result = None
    if qx is not None and qy is not None:
        log("*", "检测到 ECC 公钥坐标，优先尝试坐标验证")
        result = attack_from_coordinates(N, P, a, b, qx, qy)

    if result is None:
        log("*", "尝试有限域多项式攻击")
        result = attack_from_modular_curve(N, P, a, b)

    if result is None:
        log("-", "未能恢复因子", C.RED)
        log("!", "当前模块针对 N=x*y 且 y²=x³+a*x+b (mod P)", C.YELLOW)
        log("!", "若坐标经过偏移、next_prime 或其他变换，需要对应攻击模块", C.YELLOW)
        return False

    p, q = result
    log("+", "成功恢复 RSA 素因子", C.GREEN)
    recover_rsa(N, e, p, q, ciphertext)
    return True



def parse_int(value):
    """支持 0x 前缀十六进制、十进制以及带正负号的数值。"""
    value = str(value).strip().replace("_", "")
    if not value:
        raise ValueError("空数值")
    return int(value, 0)


def normalize_key(key):
    return re.sub(r"[^a-z0-9]", "", key.lower())


def load_text_file(path):
    """读取形如 'Curve a: -0x3' 的题目参数文件。"""
    data = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = normalize_key(key)
            value = value.strip()
            if not value:
                continue
            try:
                data[key] = parse_int(value)
            except ValueError:
                continue
    return data


def get_value(data, name, cli_value=None, required=True):
    if cli_value is not None:
        return cli_value

    for alias in ALIASES[name]:
        key = normalize_key(alias)
        if key in data:
            return data[key]

    if required:
        raise ValueError("缺少参数: " + name)
    return None


def check_curve_point(x, y, P, a, b):
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + a * x + b)) % P == 0


def validate_factors(N, x, y, P, a, b):
    """验证 x*y=N、曲线关系以及素性。"""
    if x <= 1 or y <= 1:
        return False, "因子不大于 1"

    if x * y != N:
        return False, "坐标乘积不等于 N"

    if not check_curve_point(x, y, P, a, b):
        return False, "ECC 曲线关系不成立"

    if not isprime(x) or not isprime(y):
        return False, "坐标不是两个素数"

    return True, "验证通过"


def roots_from_factorization(poly, P):
    """从有限域多项式分解结果中提取所有一次因子的根。"""
    _, factors = factor_list(poly, modulus=P)
    roots = []

    for factor, multiplicity in factors:
        if factor.degree() != 1:
            continue

        coeffs = factor.all_coeffs()
        if len(coeffs) != 2:
            continue

        c1, c0 = map(int, coeffs)
        c1 %= P
        c0 %= P

        if c1 == 0:
            continue

        root = (-c0 * pow(c1, -1, P)) % P
        roots.append(root)

    return list(dict.fromkeys(roots))


def attack_from_coordinates(N, P, a, b, qx, qy):
    print("[*] 模式: 已知 ECC 公钥坐标")

    # 首先尝试题目约定：RSA p=Qx, q=Qy
    candidates = [
        ("Qx * Qy", qx, qy),
    ]

    for name, x, y in candidates:
        if x is None or y is None:
            continue

        ok, reason = validate_factors(N, x, y, P, a, b)
        if ok:
            print("[+] 命中:", name)
            return x, y

        print("[-]", name, ":", reason)

    # 坐标可能有一项直接与 N 有公因子
    for name, value in (("Qx", qx), ("Qy", qy)):
        if value is None:
            continue
        g = gcd(N, value)
        if 1 < g < N:
            other = N // g
            print("[+] gcd 命中:", name)
            # 只有确认坐标顺序和曲线关系后才返回
            for x, y in ((g, other), (other, g)):
                ok, _ = validate_factors(N, x, y, P, a, b)
                if ok:
                    return x, y

    return None


def attack_from_modular_curve(N, P, a, b):
    """
    对 N=x*y 和 y^2=x^3+a*x+b (mod P)：
    构造 x^5+a*x^3+b*x^2-N^2 = 0 (mod P)。
    """
    print("[*] 模式: 未知坐标，有限域多项式分解")
    X = Symbol("X")

    poly_expr = X**5 + a * X**3 + b * X**2 - N**2
    poly = Poly(poly_expr, X, modulus=P)

    print("[*] 正在分解五次多项式...")
    roots = roots_from_factorization(poly, P)
    print("[*] 找到一次因子根数量:", len(roots))

    for x in roots:
        if x <= 1 or x >= P:
            continue

        if N % x != 0:
            continue

        y = N // x
        ok, reason = validate_factors(N, x, y, P, a, b)

        if ok:
            print("[+] 多项式根通过全部验证")
            return x, y

        print("[-] 候选根未通过验证:", reason)

    return None


def recover_rsa(N, e, p, q, ciphertext=None):
    if p * q != N:
        raise ValueError("p*q != N")

    if not isprime(p) or not isprime(q):
        raise ValueError("p 或 q 不是素数，不能按普通 RSA 素因子处理")

    phi = (p - 1) * (q - 1)
    if gcd(e, phi) != 1:
        raise ValueError("e 与 phi(N) 不互素，无法直接求逆")

    d = pow(e, -1, phi)

    print("\n========== RSA RECOVERED ==========")
    print("p =", hex(p))
    print("q =", hex(q))
    print("N =", hex(N))
    print("e =", hex(e))
    print("phi =", hex(phi))
    print("d =", hex(d))
    print("===================================\n")

    if ciphertext is not None:
        m = pow(ciphertext, d, N)
        plaintext = m.to_bytes(max(1, (m.bit_length() + 7) // 8), "big")
        print("[+] plaintext int =", m)
        print("[+] plaintext hex =", plaintext.hex())
        try:
            print("[+] plaintext bytes =", plaintext.decode("utf-8"))
        except UnicodeDecodeError:
            print("[+] plaintext bytes =", repr(plaintext))

    return d



def main():
    parser = argparse.ArgumentParser(
        description="ECC-coordinate RSA factor recovery tool"
    )
    parser.add_argument("-i", "--input", help="题目参数 TXT 文件（非交互模式）")
    parser.add_argument("--N", help="RSA modulus")
    parser.add_argument("--e", help="RSA public exponent")
    parser.add_argument("--P", help="ECC field prime")
    parser.add_argument("--a", help="ECC curve coefficient a")
    parser.add_argument("--b", help="ECC curve coefficient b")
    parser.add_argument("--qx", help="ECC public point x coordinate")
    parser.add_argument("--qy", help="ECC public point y coordinate")
    parser.add_argument("--c", "--ciphertext", dest="ciphertext",
                        help="RSA ciphertext")
    parser.add_argument("-I", "--interactive", action="store_true",
                        help="强制进入交互模式")
    args = parser.parse_args()

    # 无参数启动时默认进入交互界面
    use_interactive = args.interactive or len(sys.argv) == 1

    try:
        if use_interactive:
            config = interactive_config()
            if config is None:
                return
        else:
            data = load_text_file(args.input) if args.input else {}

            config = {
                "N": get_value(data, "n", parse_int(args.N) if args.N else None),
                "e": get_value(data, "e", parse_int(args.e) if args.e else None),
                "P": get_value(data, "p", parse_int(args.P) if args.P else None),
                "a": get_value(data, "a", parse_int(args.a) if args.a else None),
                "b": get_value(data, "b", parse_int(args.b) if args.b else None),
                "qx": get_value(data, "qx", parse_int(args.qx) if args.qx else None,
                                required=False),
                "qy": get_value(data, "qy", parse_int(args.qy) if args.qy else None,
                                required=False),
                "ciphertext": get_value(
                    data, "ciphertext",
                    parse_int(args.ciphertext) if args.ciphertext else None,
                    required=False
                ),
            }
            banner()
            log("+", "参数加载完成", C.GREEN)

        print()
        success = run_attack(config)
        if success:
            log("+", "任务完成", C.GREEN)
        else:
            log("-", "任务结束：没有找到可验证的 RSA 因子", C.RED)

    except KeyboardInterrupt:
        print()
        log("!", "用户中断", C.YELLOW)
    except Exception as exc:
        log("!", f"运行错误: {exc}", C.RED)
        sys.exit(2)


if __name__ == "__main__":
    main()
