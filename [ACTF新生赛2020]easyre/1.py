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