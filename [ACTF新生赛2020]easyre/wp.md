### [ACTF新生赛2020]easyre

题型：REVERSE

考点：UPX脱壳，ida反编译

解题思路：

1.题目给了一个easyre.exe，IDE查壳：

<img src="./1.png" alt="1" style="zoom:75%;" />

发现有个upx壳，试图脱壳：

<img src="./2.png" alt="2" style="zoom:75%;" />

成功！！

将脱壳后的文件称为easyre1.exe。，拖到IDA看看main

```c
int __cdecl main(int argc, const char **argv, const char **envp)
{
  _BYTE _F___N___(I?_@[12]; // [esp+12h] [ebp-2Eh] BYREF
  _DWORD v5[3]; // [esp+1Eh] [ebp-22h]
  _BYTE v6[5]; // [esp+2Ah] [ebp-16h] BYREF
  int v7; // [esp+2Fh] [ebp-11h]
  int v8; // [esp+33h] [ebp-Dh]
  int v9; // [esp+37h] [ebp-9h]
  char n125; // [esp+3Bh] [ebp-5h]
  int i; // [esp+3Ch] [ebp-4h]

  __main();
  qmemcpy(_F___N___(I?_@, "*F'\"N,\"(I?+@", sizeof(_F___N___(I?_@));
  printf("Please input:");
  scanf("%s", v6);
  if ( v6[0] != 65 || v6[1] != 67 || v6[2] != 84 || v6[3] != 70 || v6[4] != 123 || n125 != 125 )
    return 0;
  v5[0] = v7;
  v5[1] = v8;
  v5[2] = v9;
  for ( i = 0; i <= 11; ++i )
  {
    if ( _F___N___(I?_@[i] != _data_start__[*((char *)v5 + i) - 1] )
      return 0;
  }
  printf("You are correct!");
  return 0;
}
```

**65 -> A,67 -> C,84 -> T,70 -> F,123 -> {**

解读代码：`target[i] == table[input_mid[i] - 1]`。即输入中间第 `i` 个字符的 ASCII 值减 1，作为下标去查 `table`，结果必须等于 `target[i]`。

目标字符串 `target` 的前 12 字节是：

```text
索引: 0  1  2  3  4  5  6  7  8  9 10 11
字符: *  F  '  "  N  ,  "  (  I  ?  +  @
```

`_data_start__`的字节是：

```
.data:00402000                 public __data_start__
.data:00402000 ; char _data_start__[]
.data:00402000 __data_start__  db 7Eh                  ; DATA XREF: _main+EC↑r
.data:00402000                                         ; Alternative name is '_table'
.data:00402001 aZyxwvutsrqponm db '}|{zyxwvutsrqponmlkjihgfedcba`_^]\[ZYXWVUTSRQPONMLKJIHGFEDCBA@?>='
.data:00402042                 db '<;:9876543210/.-,+*)(',27h,'&%$# !"',0
.data:00402060                 align 40h
```

加在一起等价于：

```
char target[12] = "*F'\"N,\"(I?+@";
char table[] = {
    0x7E,
    '}','|','{','z','y','x','w','v','u','t','s','r','q','p','o','n','m',
    'l','k','j','i','h','g','f','e','d','c','b','a','`','_','^',']','\\','[',
    'Z','Y','X','W','V','U','T','S','R','Q','P','O','N','M','L','K','J','I',
    'H','G','F','E','D','C','B','A','@','?','>','=',
    '<',';',':','9','8','7','6','5','4','3','2','1','0','/','.',',','-','+',
    '*',')','(',
    '\'',
    '&','%','$','#',' ','!','"',
    0
};

if (buf[0] != 'A' || buf[1] != 'C' || buf[2] != 'T' ||
    buf[3] != 'F' || buf[4] != '{' || buf[17] != '}')
    return 0;

for (i = 0; i <= 11; ++i) {
    if (target[i] != table[buf[5 + i] - 1])
        return 0;
}
```

python

```
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# target: .rodata 里被 qmemcpy 拷贝的字符串（前12字节有效）
target = b"*F'\"N,\"(I?+@"

# table: 从 0x402000 开始 dump 的 _data_start__ / _table
# 注意：第一字节是 0x7E，后面接 '}|{...' 直到 '\0'
table = bytes([
    0x7E,
]) + b'} |{zyxwvutsrqponmlkjihgfedcba`_^]\\[ZYXWVUTSRQPONMLKJIHGFEDCBA@?>=' \
    .replace(b' ', b'')  # 注意这里去掉空格，空格在下面单独补

# 上面写得太绕，换一种更直接的写法：按 .data 原文构造
table = bytes([
    0x7E,
    ord('}'), ord('|'), ord('{'), ord('z'), ord('y'), ord('x'), ord('w'),
    ord('v'), ord('u'), ord('t'), ord('s'), ord('r'), ord('q'), ord('p'),
    ord('o'), ord('n'), ord('m'), ord('l'), ord('k'), ord('j'), ord('i'),
    ord('h'), ord('g'), ord('f'), ord('e'), ord('d'), ord('c'), ord('b'),
    ord('a'), ord('`'), ord('_'), ord('^'), ord(']'), ord('\\'), ord('['),
    ord('Z'), ord('Y'), ord('X'), ord('W'), ord('V'), ord('U'), ord('T'),
    ord('S'), ord('R'), ord('Q'), ord('P'), ord('O'), ord('N'), ord('M'),
    ord('L'), ord('K'), ord('J'), ord('I'), ord('H'), ord('G'), ord('F'),
    ord('E'), ord('D'), ord('C'), ord('B'), ord('A'), ord('@'), ord('?'),
    ord('>'), ord('='), ord('<'), ord(';'), ord(':'), ord('9'), ord('8'),
    ord('7'), ord('6'), ord('5'), ord('4'), ord('3'), ord('2'), ord('1'),
    ord('0'), ord('/'), ord('.'), ord(','), ord('-'), ord('+'), ord('*'),
    ord(')'), ord('('), ord("'"), ord('&'), ord('%'), ord('$'), ord('#'),
    ord(' '), ord('!'), ord('"'),
    0x00,
])

# 校验长度
assert len(target) == 12, f"target 长度应为 12, 实际 {len(target)}"
assert table[0] == 0x7E, "表起始应为 0x7E"

# 反查：target[i] == table[input[i] - 1]
# 所以 input[i] = (table 中 target[i] 的下标) + 1
mid = bytearray()
for i, t in enumerate(target):
    idx = table.index(t)          # 在 table 中找到 target[i] 的下标
    mid.append(idx + 1)           # 输入字符 = 下标 + 1
    print(f"[{i:2d}] target={chr(t)!r:6}  table_idx={idx:3d}  input={chr(idx+1)!r}")

flag = b"ACTF{" + bytes(mid) + b"}"
print("\n中间 12 字符:", mid.decode())
print("最终 flag    :", flag.decode())
```

最终 flag    : **ACTF{U9X_1R_W6@T?}**