```
题目方向：reverse
来源：kali 做题包
```

## 一、R1-RC4

1.题目：r1文件

2.考点分析：DIE壳分析+IDA反编译+rc4解密。

3.解题思路：

a）DIE分析：

<img src="F:\123\终极题-做题包\reverse\R1-RC4\1.png" alt="1" style="zoom:55%;" />

未加壳。

b）IDA反编译：

main函数,F5编译：

```
int __fastcall main(int argc, const char **argv, const char **envp)
{
  char s1[128]; // [rsp+0h] [rbp-100h] BYREF
  char s[128]; // [rsp+80h] [rbp-80h] BYREF

  printf("input: ");
  if ( !fgets(s, 128, stdin) )
    return 1;
  s[strcspn(s, "\n")] = 0;
  if ( strlen(s) == 27 )
  {
    rc4("hunan-2026", 10, s, 27, s1);
    if ( !memcmp(s1, &enc, 0x1Bu) )
      puts("correct");
    else
      puts("wrong");
    return 0;
  }
  else
  {
    puts("wrong");
    return 1;
  }
}
```

输入27字节数据，与密钥**hunan-2026** 做RC4运算，结果是enc。

enc如下：
```
.rodata:0000000000002020 enc             db  27h ; '             ; DATA XREF: main+BF↑o
.rodata:0000000000002021                 db  54h ; T
.rodata:0000000000002022                 db  51h ; Q
.rodata:0000000000002023                 db 0ECh
.rodata:0000000000002024                 db  94h
.rodata:0000000000002025                 db  75h ; u
.rodata:0000000000002026                 db 0A8h
.rodata:0000000000002027                 db  87h
.rodata:0000000000002028                 db 0F3h
.rodata:0000000000002029                 db    9
.rodata:000000000000202A                 db  73h ; s
.rodata:000000000000202B                 db  98h
.rodata:000000000000202C                 db  75h ; u
.rodata:000000000000202D                 db 0F9h
.rodata:000000000000202E                 db 0B0h
.rodata:000000000000202F                 db 0F9h
.rodata:0000000000002030                 db 0D4h
.rodata:0000000000002031                 db 0C6h
.rodata:0000000000002032                 db 0BBh
.rodata:0000000000002033                 db 0EEh
.rodata:0000000000002034                 db 0DFh
.rodata:0000000000002035                 db 0BBh
.rodata:0000000000002036                 db 0D8h
.rodata:0000000000002037                 db  4Fh ; O
.rodata:0000000000002038                 db 0B8h
.rodata:0000000000002039                 db  4Fh ; O
.rodata:000000000000203A                 db  6Eh ; n
```

解密脚本如下;
```
enc = bytes.fromhex(
    "275451ec9475a887f309739875f9b0f9d4c6bbeedfbbd84fb84f6e"
)

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]

    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

flag = rc4(b"hunan-2026", enc)
print(flag)
print(flag.decode(errors="replace"))
```

**flag{rc4_4lg0r1thm_r3c0v3r}**

## 二、R2-TEA

1.题目：r1文件

2.考点分析：DIE壳分析+IDA反编译+TEA解密算法。

3.解密过程

a）DIE壳分析：无壳。

<img src="F:\123\终极题-做题包\reverse\R2-TEA\1.png" alt="1" style="zoom:50%;" />

b）IDA反编译

main函数,F5编译：

```
int __fastcall main(int argc, const char **argv, const char **envp)
{
  __int64 v4; // [rsp+8h] [rbp-88h] BYREF
  _QWORD dest[6]; // [rsp+10h] [rbp-80h] BYREF
  char s[76]; // [rsp+40h] [rbp-50h] BYREF
  int i; // [rsp+8Ch] [rbp-4h]

  printf("input: ");
  if ( !fgets(s, 64, stdin) )
    return 1;
  s[strcspn(s, "\n")] = 0;
  if ( strlen(s) == 28 )
  {
    memset(dest, 0, 0x28u);
    memcpy(dest, s, 0x1Cu);
    for ( i = 0; i <= 3; ++i )
    {
      v4 = dest[i];
      tea_encrypt_block(&v4, "ctf2026!TeaKey!");
      if ( v4 != __PAIR64__(enc[2 * i + 1], enc[2 * i]) )
      {
        puts("wrong");
        return 1;
      }
    }
    puts("correct");
    return 0;
  }
  else
  {
    puts("wrong");
    return 1;
  }
}
```

输入长度：28字节，循环4次。每次8字节块。

密钥：**ctf2026!TeaKey!** 

enc：

```
.rodata:0000000000002040 ; _DWORD enc[8]
.rodata:0000000000002040 enc             dd 0D704C80Dh, 47A12CE8h, 4C9DF6Dh, 543836Ah, 66353AAh
.rodata:0000000000002040                                         ; DATA XREF: main+10D↑o
.rodata:0000000000002040                                         ; main+133↑o
.rodata:0000000000002054                 dd 0D634D091h, 7DEDE013h, 0EEF774CDh
```

解密脚本：

```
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
```

**flag{t3a_3ncrypt10n_r3v3rs3}**

4.反思：

a）RC4算法与TEA算法均不熟悉，得加强。

## 三、R3-UPX

1.题目：r1文件

2.考点分析：DIE壳分析+IDA反编译+异或运算。

3.解密过程

a）DIE壳分析：UPX壳

<img src="F:\123\终极题-做题包\reverse\R3-UPX\1.png" alt="1" style="zoom:50%;" />

upx脱壳遇到问题，疑似`l_info` 被篡改：

```
D:\2_CTF\upx-5.0.2-win64>upx -d F:\123\终极题-做题包\reverse\R3-UPX\r3
                       Ultimate Packer for eXecutables
                          Copyright (C) 1996 - 2025
UPX 5.0.2       Markus Oberhumer, Laszlo Molnar & John Reiser   Jul 20th 2025

        File size         Ratio      Format      Name
   --------------------   ------   -----------   -----------
upx: F:\123\终极题-做题包\reverse\R3-UPX\r3: CantUnpackException: l_info corrupted

Unpacked 1 file: 0 ok, 1 error.
```

使用自创的脚本工具修复：

```
PS D:\2_CTF\UPX修复> python .\upx_fixer.py -i F:\123\终极题-做题包\reverse\R3-UPX\r3 --in-place
[i] ELF64 x86-64 (amd64), entry=0x57e8, phnum=3, 大小=5680
[!] 坏魔数 b'XXX!' 出现 1 次
    恢复 @ 0xec
[i] PackHeader @ 0x160c, u_file_size=0x38a0
[!] p_info 异常：p_filesize=0x38a0 p_blocksize=0x868
    已用 u_file_size=0x38a0 回填
[i] 无 overlay
[+] 已写出：F:\123\终极题-做题包\reverse\R3-UPX\r3
```

然后：

```
D:\2_CTF\upx-5.0.2-win64>upx -d F:\123\终极题-做题包\reverse\R3-UPX\r3
					Ultimate Packer for eXecutables
                          Copyright (C) 1996 - 2025
UPX 5.0.2       Markus Oberhumer, Laszlo Molnar & John Reiser   Jul 20th 2025

        File size         Ratio      Format      Name
   --------------------   ------   -----------   -----------
     14496 <-      5680   39.18%   linux/amd64   r3

Unpacked 1 file.
```

IDA分析main函数，F5：

```
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  char s[136]; // [rsp+0h] [rbp-90h] BYREF
  unsigned __int64 i; // [rsp+88h] [rbp-8h]

  printf("input: ");
  if ( !fgets(s, 128, stdin) )
    return 1;
  s[strcspn(s, "\n")] = 0;
  if ( strlen(s) == 19 )
  {
    for ( i = 0; i <= 0x12; ++i )
    {
      if ( ((unsigned __int8)s[i] ^ 0x4B) != byte_2010[i] )
        goto LABEL_4;
    }
    puts("correct");
    return 0;
  }
  else
  {
LABEL_4:
    puts("wrong");
    return 1;
  }
}
```

byte_2010:

```
.rodata:0000000000002010 byte_2010       db 2Dh, 27h, 2Ah, 2Ch, 30h, 3Eh, 3Bh, 33h, 14h, 26h, 7Fh
.rodata:0000000000002010                                         ; DATA XREF: main+B5↑o
.rodata:000000000000201B                 db 2Ch, 7Ah, 28h, 14h, 2Dh, 7Ah, 33h, 36h
```

解密：

```
enc = [
  0x2D, 0x27, 0x2A, 0x2C, 0x30, 0x3E, 0x3B, 0x33, 0x14, 0x26, 0x7F, 0x2C, 0x7A, 0x28, 0x14, 0x2D, 0x7A, 0x33, 0x36
]

flag = bytes([b ^ 0x4B for b in enc]).decode()
print(flag)
```

**flag{upx_m4g1c_f1x}**
