exe导入https://pyinstxtractor-web.netlify.app/

<img src="./1.png" alt="1" style="zoom:75%;" />

pyc反编译出来如下：

```py.pyc
[pydec] 检测到 Python 2.7 (魔数 0x0a0df303)
[pydec] 模块: <module>, 常量 7, 名称 4, 字节码 68 字节
def encode(s):
    str = ''
    for i in range(len(s)):
        res = ord(s[i]) ^ 32 //异或32
        res += 31 //加31
        str += chr(res) //转char类型
    return str
m = b'ek`fz13b3c5e047b`bd`0/c268e600e7c5d1`|'
strings = ''
strings = input(b'Input:')


# [不支持] 三元表达式结构异常 (then 非纯值)
print(b'Try again!')
```

python代码如下：

```
mouse="ek`fz13b3c5e047b`bd`0/c268e600e7c5d1`|"
for i in range(len(mouse)):
    char = ord(mouse[i])
    char-=31
    char^=32
    s=chr(char)
    print(s,end='')
```

<img src="./2.png" alt="2" style="zoom:75%;" />

**flag{24c4d6f158cacea10d379f711f8d6e2a}**

