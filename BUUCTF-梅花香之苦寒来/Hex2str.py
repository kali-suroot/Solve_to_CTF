with open('H2s_first.txt', 'r', encoding='utf-8') as f:
    hex_str = f.read().strip()

# 十六进制 → bytes → 字符串
data = bytes.fromhex(hex_str)
text = data.decode('utf-8')      # 中文可用 'gbk'
print(text)