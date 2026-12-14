"""
def encode(s):
    str = ''
    for i in range(len(s)):
        res = ord(s[i]) ^ 32
        res += 31
        str += chr(res)
    return str
m = b'ek`fz13b3c5e047b`bd`0/c268e600e7c5d1`|'
"""
mouse="ek`fz13b3c5e047b`bd`0/c268e600e7c5d1`|"
for i in range(len(mouse)):
    char = ord(mouse[i])
    char-=31
    char^=32
    s=chr(char)
    print(s,end='')


