# BUUCTF [ACTF新生赛2020]明文攻击 

题目：[ACTF新生赛2020]明文攻击

附件压缩包解开，是一个加密压缩包与图片。

考点：图片提取压缩包，crc校验，**ARCHPR明文攻击**

解题思路：

a）图片如下，放置于随波逐流什么都没有检测出来。遂考虑010editor。

<img src="./woo.jpg" alt="woo" style="zoom:75%;" />

<img src="./1.png" alt="1" style="zoom:75%;" />

010发现有个残缺的文件头，补之，另存为1.zip。

```
50 4B 03 04 14 00 00 00 08 00 CB A2 82 4F D8 30
C5 B0 11 00 00 00 11 00 00 00 08 00 00 00 66 6C
61 67 2E 74 78 74 2B C9 C8 2C 56 00 A2 92 8C 54
85 B4 9C C4 74 3D 00 50 4B 01 02 14 00 14 00 00
00 08 00 CB A2 82 4F D8 30 C5 B0 11 00 00 00 11
00 00 00 08 00 24 00 00 00 00 00 00 00 20 00 00
00 00 00 00 00 66 6C 61 67 2E 74 78 74 0A 00 20
00 00 00 00 00 01 00 18 00 01 02 2B 25 0B A9 D5
01 1D 7B 6F 54 0B A9 D5 01 79 58 D8 1C 0B A9 D5
01 50 4B 05 06 00 00 00 00 01 00 01 00 5A 00 00
00 37 00 00 00 00 00
```

对原res.zip考虑暴力破解，未果。后看网上教程才得知是**crc明文攻击**。

1.zip内含有**可完整解压、无密码的flag.txt**——在res.zip内有同一`flag.txt`且**crc32相同**，这就是明文攻击的基础。

<div style="display: flex; justify-content: left; gap: 10px;">
  <figure style="margin: 0;">
    <img src="./2.png" alt="图片1" style="width: 100%;" />
    <figcaption style="font-size: 14px; color: gray; text-align: center;">可完整解压、无密码的flag.txt</figcaption>
  </figure>
  <figure style="margin: 0;">
    <img src="./3.png" alt="图片2" style="width: 100%;" />
    <figcaption style="font-size: 14px; color: gray; text-align: center;">在res.zip内有同一flag.txt且crc32相同</figcaption>
  </figure>
</div>

爆破就行，等个五六分钟停下ARCHPR就行：

![4](./4.png)

另存为**res_decrypted.zip**，打开其下的txt:
**ACTF{3te9_nbb_ahh8}**