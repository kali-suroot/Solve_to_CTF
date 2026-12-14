"""
[pydec] 检测到 Python 2.7 (魔数 0x0a0df303)
[pydec] 模块: <module>, 常量 26, 名称 7, 字节码 218 字节
print(b'Welcome to Re World!')
print(b'Your input1 is your flag~')
l = len(input1)
for i in range(l):
    num = ((input1[i] + i) % 128 + 128) % 128
    code += num
for i in range(l - 1):
    code[i] = code[i] ^ code[i + 1]
print(code)
code = [b'\x1f', b'\x12', b'\x1d', '(', '0', '4', b'\x01', b'\x06', b'\x14', '4', ',', b'\x1b', 'U', '?', 'o', '6', '*', ':', b'\x01', 'D', ';', '%', b'\x13']
"""
cipher = [
    b'\x1f', b'\x12', b'\x1d', '(', '0', '4',
    b'\x01', b'\x06', b'\x14', '4', ',', b'\x1b',
    'U', '?', 'o', '6', '*', ':', b'\x01',
    'D', ';', '%', b'\x13'
]

# 统一转成整数
code = []
for x in cipher:
    if isinstance(x, bytes):
        code.append(x[0])
    else:
        code.append(ord(x))

n = len(code)
num = [0] * n

# 逆异或，从后往前
num[-1] = code[-1]
for i in range(n - 2, -1, -1):
    num[i] = code[i] ^ num[i + 1]

# 逆 (flag[i] + i) % 128
flag = ''.join(chr((num[i] - i) % 128) for i in range(n))

print(flag)