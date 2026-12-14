encode = 'REla{PSF!!fg}!Y_SN_1_0U'

table = [
    7, 8, 1, 2, 4, 5, 13, 16, 20, 21,
    0, 3, 22, 19, 6, 12, 11, 18, 9, 10,
    15, 14, 17
]

flag = [''] * len(encode)

for i in range(len(encode)):
    flag[table[i]] = encode[i]

flag = ''.join(flag)
print(flag)