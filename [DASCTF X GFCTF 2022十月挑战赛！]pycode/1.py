enc_hex = '8b2e4e858126bc8478d6a6a485215f03'

M2 = 2022072721
M3 = 2323163360
MASK = 0xffffffff

def inv_extract_number(y):
    # 逆 x = x ^ (x >> 18)
    x0 = y
    x = x0
    for _ in range(2):
        x = x0 ^ (x >> 18)

    # 逆 x = x ^ ((x << 15) & M3)
    x0 = x
    x = x0
    for _ in range(3):
        x = x0 ^ ((x << 15) & M3)

    # 逆 x = x ^ ((x << 7) & M2)
    x0 = x
    x = x0
    for _ in range(5):
        x = x0 ^ ((x << 7) & M2)

    # 逆 x = x ^ (x >> 11)
    x0 = x
    x = x0
    for _ in range(3):
        x = x0 ^ (x >> 11)

    return x & MASK

num = ''
for i in range(0, len(enc_hex), 8):
    y = int(enc_hex[i:i+8], 16)
    x = inv_extract_number(y)
    num += x.to_bytes(4, 'big').hex()

print(num)
print('DASCTF{' + num + '}')