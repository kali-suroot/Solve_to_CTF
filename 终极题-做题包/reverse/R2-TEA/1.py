enc = [
    0xD704C80D, 0x47A12CE8,
    0x04C9DF6D, 0x0543836A,
    0x066353AA, 0xD634D091,
    0x7DEDE013, 0xEEF774CD,
]

def tea_decrypt(v0, v1, k, rounds=32):
    delta = 0x9E3779B9
    total = (delta * rounds) & 0xFFFFFFFF

    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + total) ^ ((v0 >> 5) + k[3]))) & 0xFFFFFFFF
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + total) ^ ((v1 >> 5) + k[1]))) & 0xFFFFFFFF
        total = (total - delta) & 0xFFFFFFFF

    return v0, v1


def solve(endian="little", rounds=32):
    key = b"ctf2026!TeaKey!\x00"
    k = [int.from_bytes(key[i:i+4], endian) for i in range(0, 16, 4)]

    plain = b""
    for i in range(4):
        c0 = enc[2*i]      # 低 32 位
        c1 = enc[2*i+1]    # 高 32 位

        p0, p1 = tea_decrypt(c0, c1, k, rounds)

        # 因为原始 dest[i] 是按小端内存布局解释成 64 位
        block = p0.to_bytes(4, "little") + p1.to_bytes(4, "little")
        plain += block

    flag = plain[:28]      # 只取前 28 字节，后 4 字节是补的 0x00
    return flag


for e in ["little", "big"]:
    for r in [32, 16]:
        try:
            flag = solve(e, r)
            print(f"endian={e}, rounds={r}:")
            print("  repr:", repr(flag))
            print("  text:", flag.decode(errors="replace"))
        except Exception as ex:
            print(e, r, "error:", ex)