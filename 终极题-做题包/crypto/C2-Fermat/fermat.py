from math import isqrt

n = 112651553210328671389668437721396910605771768020005265403671483004582113856456044093515789658339037726499252985713481389814493046999002544243091935568541795120477689041215851309901209599004754242838485601944796378386233330000618817574005300816385691857150108773179481737472081103005598749770611540496716759301
e = 65537
c = 50890718569157415091217041993652631171676963589321490049583544430675347541150920920289121506966007367017047699666729531446440481034659968482411916750573167302314214732029191105947397310890764735420040128734310043138119673687758274773879767424491031064785493301010229401918904240248243558834713296351219351594


def fermat_factor(n, max_iter=10_000_000, verbose=True):
    """
    Fermat 分解：
    n = p*q, p <= q
    如果 p, q 很接近，则可写成：
        p = a - b
        q = a + b
        n = a^2 - b^2
    于是从 a = ceil(sqrt(n)) 开始枚举，
    检查 a^2 - n 是否为完全平方数。
    """
    a = isqrt(n)
    if a * a < n:
        a += 1

    b2 = a * a - n

    for i in range(max_iter):
        b = isqrt(b2)

        if b * b == b2:
            p = a - b
            q = a + b
            if p * q == n:
                return p, q, i

        # 更新到下一个 a：
        # (a+1)^2 - n = a^2 - n + 2a + 1
        b2 += 2 * a + 1
        a += 1

        if verbose and i > 0 and i % 1_000_000 == 0:
            print(f"[*] 已迭代 {i} 次, 当前 a = {a}")

    return None, None, max_iter


def pkcs1v15_unpad(pt):
    """
    简单处理 PKCS#1 v1.5 填充：
    00 02 ... 00 message
    如果不像填充，就原样返回。
    """
    if pt.startswith(b"\x00\x02"):
        idx = pt.find(b"\x00", 2)
        if idx != -1:
            return pt[idx + 1:]
    return pt


print("[*] 开始 Fermat 攻击...")
p, q, iters = fermat_factor(n, max_iter=10_000_000)

if p is None:
    print("[-] 在迭代上限内未分解成功。")
    print("[-] 这说明 p 和 q 差距可能较大，Fermat 攻击不适用。")
    print("[-] 可以尝试增大 max_iter，但如果 p,q 随机生成，通常不可行。")
else:
    print("[+] Fermat 分解成功！")
    print(f"[+] 迭代次数: {iters}")
    print(f"[+] p = {p}")
    print(f"[+] q = {q}")
    assert p * q == n

    phi = (p - 1) * (q - 1)

    # 恢复私钥 d
    d = pow(e, -1, phi)
    print(f"[+] d = {d}")

    # 解密
    m = pow(c, d, n)
    print(f"[+] m = {m}")

    # 转 bytes
    length = (m.bit_length() + 7) // 8
    pt = m.to_bytes(length, "big")

    print(f"[+] raw plaintext = {pt!r}")

    # 如果有 PKCS#1 v1.5 填充，尝试去掉
    pt2 = pkcs1v15_unpad(pt)
    print(f"[+] unpad plaintext = {pt2!r}")

    # 常见 flag 形式，直接打印可读内容
    try:
        print("[+] ascii =", pt2.decode())
    except UnicodeDecodeError:
        print("[-] 不是纯 ASCII，请查看 raw bytes。")