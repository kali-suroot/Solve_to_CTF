enc = [
  0x2D, 0x27, 0x2A, 0x2C, 0x30, 0x3E, 0x3B, 0x33, 0x14, 0x26, 0x7F, 0x2C, 0x7A, 0x28, 0x14, 0x2D, 0x7A, 0x33, 0x36
]

flag = bytes([b ^ 0x4B for b in enc]).decode()
print(flag)

"""
题干算法
if ( strlen(s) == 19 )
{
  for ( i = 0; i <= 0x12; ++i )
  {
    if ( ((unsigned __int8)s[i] ^ 0x5A) != enc[i] )
      goto wrong;
  }
  correct;
}
①取19字节
②异或算法s[i] ^ 0x5A == enc[i]
反推s[i]：s[i] = enc[i] ^ 0x5A
由此解题。
"""

"""
1.变量名 `d` 和字符串内容都可以直接改，自动把所有 `XXh` 格式的十六进制数转成 `0x` 开头的标准 C/Python 风格十六进制：
d="0Bh, 1, 0Ch, 0Ah, 16h, 18h, 1Dh, 15h, 32h, 18h, 3, 1Dh, 59h, 0Eh, 6, 32h, 0, 5Eh, 10h"
print(','.join(f"0x{int(x.strip().rstrip('h'),16):x}"for x in d.split(',')))

想要大写就把:x换成:X
"""