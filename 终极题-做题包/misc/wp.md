```
题目方向：Misc
来源：kali 做题包
```
## 一、M1-图片藏包

1.题目

给了一张图片challenge.png：

<img src="F:\123\终极题-做题包\misc\M1-图片藏包\challenge.png" alt="challenge" style="zoom:25%;" />

根据题意，寻找隐藏的数据包。

2.考点分析：**图片zip包分离、魔数识别** 。

3.解题过程

随波逐流分析图片：

```
◆图片基础属性信息:
--------------------------------------------------------------------------------
Comment:zip password: hunan2026

Png文件结束标志[49 45 4E 44 AE 42 60 82]后信息提取保存在F:/123/终极题-做题包/misc/M1-图片藏包\challenge_end.txt中(显示前200字符)：
504b0304140000000800d0a65e5db5b4cd10180000001600000008000000666c61672e7478744bcb494caf2e2e314e37884fce3031cc8baf322ca8e50200504b01021403140000000800d0a65e5db5b4cd10180000001600000008000000000000000000......

◆Binwalk文件包含检测:
--------------------------------------------------------------------------------
1:PNG image, 900 x 400, 8-bit/color RGB, non-interlaced
2:LZMA compressed data, properties: 0x51, dictionary size: 1207959552 bytes, uncompressed size: 262918984099 bytes
3:LZMA compressed data, properties: 0xA3, dictionary size: -1879048192 bytes, uncompressed size: 131459457862 bytes
4:Zip archive data, at least v2.0 to extract, compressed size: 24, uncompressed size: 22, name: flag.txt
5:End of Zip archive, footer length: 22
另有 2 处 zlib 魔数命中 —— zlib 魔数仅 2 字节，多为压缩数据误报，无提取规则。
```

据此可知，图片有两条信息。

a）图片内含zip包（binwalk、504b0304魔数头证明）

b）zip密码：**hunan2026**

将challenge_end.txt导入到十六进制的010 Editor中，另存为1.zip；使用hunan2026打开。

```flag.txt
flag{st3g0_ch41n_z1p}
```

## 二、M2-ICMP隧道

1.题目：一个ICMP数据包。

2.考点分析：**ICMP报文识别、wireshark的熟练使用** 。

3.解题过程

随波逐流分析数据包：ZmxhZ3sxAVe ->base64:**flag{1W**

wireshark分析发现，第2、5、7、9数据包后面都有base64：

```
0000   00 50 56 ee 89 6f 00 0c 29 d4 b1 4a 08 00 45 00   .PV..o..)..J..E.
0010   00 27 00 01 00 00 40 01 54 c1 0a 09 09 02 0a 09   .'....@.T.......
0020   09 01 08 00 b7 f8 12 34 00 01 30 31 7c 5a 6d 78   .......4..01|Zmx
0030   68 5a 33 73 78                                    hZ3sx

0000   00 50 56 ee 89 6f 00 0c 29 d4 b1 4a 08 00 45 00   .PV..o..)..J..E.
0010   00 27 00 01 00 00 40 01 54 c1 0a 09 09 02 0a 09   .'....@.T.......
0020   09 01 08 00 2b 62 12 34 00 02 30 32 7c 59 32 31   ....+b.4..02|Y21
0030   77 58 33 52 31                                    wX3R1

0000   00 50 56 ee 89 6f 00 0c 29 d4 b1 4a 08 00 45 00   .PV..o..)..J..E.
0010   00 27 00 01 00 00 40 01 54 c1 0a 09 09 02 0a 09   .'....@.T.......
0020   09 01 08 00 91 63 12 34 00 03 30 33 7c 62 6d 34   .....c.4..03|bm4
0030   7a 62 46 38 7a                                    zbF8z

0000   00 50 56 ee 89 6f 00 0c 29 d4 b1 4a 08 00 45 00   .PV..o..)..J..E.
0010   00 27 00 01 00 00 40 01 54 c1 0a 09 09 02 0a 09   .'....@.T.......
0020   09 01 08 00 f4 41 12 34 00 04 30 34 7c 65 47 59   .....A.4..04|eGY
0030   78 62 48 30 3d                                    xbH0=
```

连起来是：**ZmxhZ3sxY21wX3R1bm4zbF8zeGYxbH0=**

解密：**flag{1cmp_tunn3l_3xf1l}**

## 三、M3-邮件取证

1.题目：一个.eml文件。

2.考点分析：

3.解题思路

用笔记本打开文件：

```txt
Content-Type: multipart/mixed; boundary="===============6970851617213022593=="
MIME-Version: 1.0
From: boss@corp.local <Boss>
To: alice@corp.local
Subject: =?utf-8?b?Rlc6IOacuuWvhumZhOS7tiAodXJnZW50KQ==?=
Date: Fri, 30 Oct 2026 20:54:36 +0800
Message-ID: <179336487648.1205181.5774318032220831671@corp.local>
X-Secret-Hint: zip password: hunan2026

--===============6970851617213022593==
Content-Type: text/plain; charset="utf-8"
MIME-Version: 1.0
Content-Transfer-Encoding: base64

QWxpY2UsCgrpmYTku7bph4zmmK/kvaDopoHnmoTkuJzopb/jgIIKCkJvc3MK

--===============6970851617213022593==
Content-Type: application/zip
MIME-Version: 1.0
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="secret.zip"

UEsDBBQAAAAIANKmXl3RIhmpGAAAABYAAAAIAAAAZmxhZy50eHRLy0lMrzbONTHMiU8zKDLOKzZM
Lq7lAgBQSwECFAMUAAAACADSpl5d0SIZqRgAAAAWAAAACAAAAAAAAAAAAAAAgAEAAAAAZmxhZy50
eHRQSwUGAAAAAAEAAQA2AAAAPgAAAAAA

--===============6970851617213022593==--

```

发现附件里面有一个**secret.zip**,密码是**hunan2026** 。

将base64编码转为hex，导入到十六进制的010 Editor中，另存为1.zip；使用hunan2026打开。

```
UEsDBBQAAAAIANKmXl3RIhmpGAAAABYAAAAIAAAAZmxhZy50eHRLy0lMrzbONTHMiU8zKDLOKzZM
Lq7lAgBQSwECFAMUAAAACADSpl5d0SIZqRgAAAAWAAAACAAAAAAAAAAAAAAAgAEAAAAAZmxhZy50
eHRQSwUGAAAAAAEAAQA2AAAAPgAAAAAA

504b0304140000000800d2a65e5dd12219a9180000001600000008000000666c61672e7478744bcb494caf36ce3531cc894f332832ce2b364c2eaee50200504b01021403140000000800d2a65e5dd12219a91800000016000000080000000000000000000000800100000000666c61672e747874504b05060000000001000100360000003e0000000000
```

**flag{3m41l_f0r3ns1cs}**

顺便说一句——图片藏包与本题均没有密码，直接可打开。

