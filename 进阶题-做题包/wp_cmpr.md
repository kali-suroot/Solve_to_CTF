# WriteUp

## M1 图片 LSB

- 思路：
- 关键脚本：
- Flag：

## M2 DNS 流量

- 思路：
- 关键命令：
- Flag：

## M3 PNG 高度

- 思路：
- 关键脚本：
- Flag：

## M4 音频 LSB

- 思路：
- 关键脚本：
- Flag：

---

## C1 RSA 共模

- 思路：
- 关键脚本：

```python
from math import gcd

# 扩展欧几里得算法
def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

# 处理负指数的模幂
def mod_pow(base, exp, mod):
    if exp < 0:
        # 求 base 在模 mod 下的逆元
        base_inv = pow(base, -1, mod)
        return pow(base_inv, -exp, mod)
    else:
        return pow(base, exp, mod)

c1 = 85839798622907272130781644223126267970699982438104293719282319802483880576404278099598171751166758835346667185391063948971863696373208002353820802940982617021962483646521337709732401908920146933526289263571959995366280138525130203772604878882060596281589471020327383969489608141017396948535033704773429631020
n = 119953041368400896966618752531558291650883483769793353087311474506801622496225628558834825297173827970011089495456208467441253354535346362288786087909242845710452340447156511446577061989252074577256011711702616482274130538959462310455153412068532144313389309159078408891849833921675401146810829817248630295639
e1 = 17
c2 = 9339312136694199002523678674243259877505774989347618718044690246161957622828095154332145074010331162774453097562706967116754935808467361652607003353312943172652629451234052729495101296760976228621378018119805523764879183932179549164593100563364095767167160172863508604803255247367067282755064138623473138337
e2 = 65537

# 求 e1, e2 的最大公约数
g = gcd(e1, e2)
print("gcd(e1, e2) =", g)

# 如果互质，进行共模攻击
if g == 1:
    _, a, b = egcd(e1, e2)
    print("a =", a)
    print("b =", b)
    
    m = (mod_pow(c1, a, n) * mod_pow(c2, b, n)) % n
    
    print("[+] 明文", m)

   # 将整数转为字节并解码
    plaintext = m.to_bytes((m.bit_length() + 7) // 8, 'big').decode()
    print("[+] 整数转为字节并解码", plaintext)
else:
    print("[!] e1 和 e2 不互质，无法直接使用共模攻击")
```

- Flag：`flag{rs4_c0mm0n_m0dulus}`

## C2 RSA 广播

- 思路：
- 关键脚本：

```python
# -*- coding: utf-8 -*-
"""
RSA 五进制 / 多组参数解密工具（通用增强版）

新增/支持：
  * 单组 (N, c)：小因子 / 费马分解 / sympy 分解后解密
  * 多组 (N, c) 且 e 很小：Håstad 广播攻击（CRT + 整数 e 次开根）
  * 多组 N 之间有公因子：直接 gcd 分解，各自解密
  * 小指数直开：m^e < N 时直接对 c 开 e 次根
  * 5 进制 / 10 进制参数自动识别（只含 0-4 的长数字按 5 进制）
  * 支持带 N= / c= / e= 标签，也支持纯数字按顺序配对

用法：
  python RSA_五进制参数解密工具.py            # 交互粘贴，空行结束
  python RSA_五进制参数解密工具.py 题目.txt   # 直接读文件，最省事
"""
import re
import sys
import sympy
from math import gcd, isqrt
from sympy.ntheory.modular import crt
# ==================== 可调参数 ====================
BASE = None            # None=自动识别；也可强制写 5 或 10
COMMON_E = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 257, 65537]
SMALL_E = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31]   # 广播攻击只对这些小 e 有意义
FACTOR_LIMIT = 10 ** 6   # 先试除的小因子上限
FERMAT_LIMIT = 200000    # 费马分解的搜索步数
# =================================================
# ---------- 基础工具 ----------
def iroot(n, k):
    """整数 k 次根，返回 (根, 是否恰好整除)"""
    if n < 0:
        return None, False
    if n < 2 or k == 1:
        return n, True
    lo, hi = 0, 1 << ((n.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, lo ** k == n
def long_to_bytes(m):
    if m == 0:
        return b"\x00"
    return m.to_bytes((m.bit_length() + 7) // 8, "big")
def try_text(m):
    """把整数转成可读文本；不是可打印文本就返回 None"""
    if m is None or m <= 0:
        return None
    b = long_to_bytes(m)
    for enc in ("utf-8", "latin-1"):
        try:
            s = b.decode(enc)
        except Exception:
            continue
        if s and all(ch.isprintable() or ch in "\r\n\t" for ch in s):
            return s
    return None
def guess_base(num_strs):
    """自动判断 5 进制还是 10 进制"""
    if BASE in (5, 10):
        return BASE
    if not num_strs:
        return 10
    only_04 = all(all(ch in "01234" for ch in s) for s in num_strs)
    long_enough = max(len(s) for s in num_strs) >= 20
    return 5 if (only_04 and long_enough) else 10


def to_int(s, base):
    return int("".join(s.split()), base)
# ---------- 输入解析 ----------
def parse_params(text):
    """返回 ([(N_str, c_str), ...], [e, ...])"""
    Ns = re.findall(r"(?<![A-Za-z])N\s*=\s*([0-9]+)", text, re.I)
    Cs = re.findall(r"(?<![A-Za-z])c\s*=\s*([0-9]+)", text, re.I)
    Es = re.findall(r"(?<![A-Za-z])e\s*=\s*([0-9]+)", text, re.I)

    if Ns and Cs and len(Ns) == len(Cs):
        pairs = list(zip(Ns, Cs))
    else:
        # 没有标签时，退化为：数字按出现顺序两两配对
        toks = re.findall(r"[0-9]+", text)
        pairs = [(toks[i], toks[i + 1]) for i in range(0, len(toks) - 1, 2)]

    return pairs, [int(x) for x in Es]
# ---------- 攻击方法 ----------
def print_plain(tag, m):
    text = try_text(m)
    if text:
        print(f"  [+] {tag} 明文 = {text}")
        return True
    return False
def common_factor_attack(groups, e_list):
    """多组 N 之间有公因子"""
    found = False
    k = len(groups)
    for i in range(k):
        for j in range(i + 1, k):
            N1, c1 = groups[i]
            N2, c2 = groups[j]
            g = gcd(N1, N2)
            if 1 < g < min(N1, N2):
                print(f"\n[公因子攻击] gcd(N{i+1}, N{j+1}) = {g}")
                for N, c, idx in ((N1, c1, i + 1), (N2, c2, j + 1)):
                    p, q = g, N // g
                    if decrypt_with_factors(N, c, {p: 1, q: 1}, e_list):
                        found = True
    return found
def hastad_attack(groups, e_list):
    """Håstad 广播攻击：同一明文、小 e、多组不同模数"""
    if len(groups) < 3:
        return False
    Ns = [g[0] for g in groups]
    Cs = [g[1] for g in groups]

    # CRT 要求模数两两互素
    for i in range(len(Ns)):
        for j in range(i + 1, len(Ns)):
            if gcd(Ns[i], Ns[j]) != 1:
                return False

    found = False
    for e in e_list:
        if e < 2 or e > len(groups):
            continue
        X, _ = crt(Ns, Cs)
        X = int(X)
        root, exact = iroot(X, e)
        if exact:
            if print_plain(f"Håstad 广播攻击 (e={e}) ", root):
                found = True
    return found
def small_e_direct(groups, e_list):
    """m^e < N 时可以直接开根（不需要分解 N）"""
    found = False
    for idx, (N, c) in enumerate(groups, 1):
        for e in e_list:
            if e < 2:
                continue
            root, exact = iroot(c, e)
            if exact and print_plain(f"第 {idx} 组 小指数直开 (e={e}) ", root):
                found = True
    return found
def fermat_factor(n, limit=FERMAT_LIMIT):
    """p、q 很接近时用费马分解"""
    a = isqrt(n)
    if a * a == n:
        return a, a
    for i in range(1, limit + 1):
        b2 = (a + i) ** 2 - n
        b = isqrt(b2)
        if b * b == b2:
            return a + i - b, a + i + b
    return None
def factor_N(n):
    """先试小因子，再试费马，最后交给 sympy 完整分解"""
    fac = sympy.factorint(n, limit=FACTOR_LIMIT)
    if all(sympy.isprime(p) for p in fac):
        return fac

    pair = fermat_factor(n)
    if pair and pair[0] * pair[1] == n:
        return {pair[0]: 1, pair[1]: 1}
    return sympy.factorint(n)
def decrypt_with_factors(n, c, fac, e_list):
    """已知 N 的分解，枚举 e 解密"""
    phi = 1
    for p, exp in fac.items():
        phi *= (p ** (exp - 1)) * (p - 1)
    print(f"  factor = {fac}")
    print(f"  phi    = {phi}")
    found = False
    for e in e_list:
        if gcd(e, phi) != 1:
            continue
        try:
            d = pow(e, -1, phi)
            m = pow(c, d, n)
        except Exception:
            continue
        if print_plain(f"e={e}  d={d} ", m):
            found = True
    return found
def factor_attack(groups, e_list):
    """单组/多组分别分解 N 后解密"""
    found = False
    for idx, (N, c) in enumerate(groups, 1):
        print(f"\n[分解 N] 第 {idx} 组，N 位数 = {len(str(N))}")
        try:
            fac = factor_N(N)
        except Exception as ex:
            print(f"  分解失败：{ex}")
            continue
        if len(fac) == 1 and list(fac.values())[0] == 1 and sympy.isprime(N):
            fac = {N: 1}  # 把 N 当素数处理（phi = N-1）
        if decrypt_with_factors(N, c, fac, e_list):
            found = True
    return found
def solve(groups, e_list):
    N = len(groups)
    print("=" * 64)
    print(f"共 {N} 组 (N, c)")
    for i, (n, c) in enumerate(groups, 1):
        print(f"  第{i}组: N 位数={len(str(n))}, c 位数={len(str(c))}")
    solved = False
    if N >= 2:
        solved |= common_factor_attack(groups, e_list)
    if N >= 3:
        solved |= hastad_attack(groups, e_list)
    solved |= small_e_direct(groups, e_list)
    # 便宜的招都用完还不行，才去分解 N（1024 位大数分解会很慢）
    if not solved:
        solved |= factor_attack(groups, e_list)

    print("\n" + "=" * 64)
    if solved:
        print("完成。上面 [+] 行就是明文。")
    else:
        print("没解出来：请确认 e、N/c 是否完整，或该题需要其他攻击（共模、CRT 填充等）。")
def run_text(text, explicit_e=None):
    pairs, Es = parse_params(text)
    if not pairs:
        print("没有读到任何 N/c 数据。")
        return
    base = guess_base([x for p in pairs for x in p])
    groups = [(to_int(n, base), to_int(c, base)) for n, c in pairs]
    e_list = []
    for e in (explicit_e or []) + Es:
        if e not in e_list:
            e_list.append(e)
    for e in COMMON_E:
        if e not in e_list:
            e_list.append(e)
    print(f"识别进制：{base} 进制")
    if e_list:
        print(f"待尝试 e：{e_list}")

    solve(groups, e_list)
def main():
    print("RSA 五进制 / 多组参数解密工具（通用增强版）")
    print("-" * 64)
    # 命令行直接给文件路径：python 脚本.py 题目.txt
    if len(sys.argv) > 1:
        path = sys.argv[1]
        with open(path, encoding="utf-8", errors="ignore") as f:
            run_text(f.read())
        return
    print("用法：")
    print("  格式：n=…… / c=…… 成对粘贴；不要用 n1= / c1= 带下标的标签（识别不了）")
    print("  直接粘贴多组 N 和 c（可带 N=/c= 前缀，也可纯数字）")
    print("  空行结束计算；输入 q 退出")
    print("  也可以：python 本脚本.py 题目.txt")
    print("-" * 64)
    while True:
        print("\n请粘贴本批数据（空行结束，q 退出）：")
        lines = []
        while True:
            try:
                line = input()
            except (EOFError, KeyboardInterrupt):
                print("\n已退出。")
                return
            if line.strip().lower() in ("q", "quit", "exit"):
                print("已退出。")
                return
            if line.strip() == "":
                break
            lines.append(line)
        text = "\n".join(lines)
        if not text.strip():
            print("没有输入内容，请重新粘贴。")
            continue
        run_text(text)
if __name__ == "__main__":
    main()
```

- Flag：`flag{rs4_h4st4d_b4s1c}`

## C3 LCG 预测

- 思路：
- 关键脚本：
- Flag：`flag{lcg_pr3d1ct10n}`

## C4 DSA 随机数复用

- 思路：
- 关键脚本：
- Flag：

---

## P1 ret2text

- 保护检查：
- 偏移：
- Exp：
- Flag：

## P2 格式化字符串

- 参数位置：
- 写入地址：
- Exp：
- Flag：

## P3 shellcode

- 偏移：
- Shellcode：
- Exp：
- Flag：

---

## R1 单字节异或

- 分析：
- 脚本：
- Flag：

## R2 算术变换

- 分析：
- 脚本：
- Flag：

## R3 UPX

- 脱壳：
- 分析：
- Flag：

---

## 总结

- 新掌握的方法：
- 还不熟、要继续练的点：
