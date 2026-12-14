##### [NewStarCTF 2023 公开赛道]隐秘的图片

题目附件：key1.png 与 key2.png

<center class="half">
    <img src="key1.png" width="300"/>
    <img src="key2.png" width="300"/>
</center>

**考点：双图组合**

解题过程：

1.先看看 key1.png 与 key2.png 能不能读取信息：

 <img src="./1.png" alt="1" style="zoom:75%;" />

(这不是flag，但是flag又在这儿)

由此，想到双图组合式隐写。

2.将两张图片放入随波逐流工具，选择**双图组合** ：

<img src="./2.png" alt="2" style="zoom:75%;" />

然后扫描：

<img src="./3.png" alt="3" style="zoom:75%;" />

**flag{x0r_1m4ge_w1ll_g0t_fl4ggg_3394e4ecbb53}**