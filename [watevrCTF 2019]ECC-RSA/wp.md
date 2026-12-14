##### [watevrCTF 2019]ECC-RSA

ecc-rsa,py 输出的同名 txt 文件如下：

```txt
ECC Curve Prime: 0x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
Curve a: -0x3
Curve b: 0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
Gx: 0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
Gy: 0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
e: 0x10001
p * q: 0x118aaa1add80bdd0a1788b375e6b04426c50bb3f9cae0b173b382e3723fc858ce7932fb499cd92f5f675d4a2b05d2c575fc685f6cf08a490d6c6a8a6741e8be4572adfcba233da791ccc0aee033677b72788d57004a776909f6d699a0164af514728431b5aed704b289719f09d591f5c1f9d2ed36a58448a9d57567bd232702e9b28f
ciphertext: 0x3862c872480bdd067c0c68cfee4527a063166620c97cca4c99baff6eb0cf5d42421b8f8d8300df5f8c7663adb5d21b47c8cb4ca5aab892006d7d44a1c5b5f5242d88c6e325064adf9b969c7dfc52a034495fe67b5424e1678ca4332d59225855b7a9cb42db2b1db95a90ab6834395397e305078c5baff78c4b7252d7966365afed9e
```

本题是RSA的ECC变种题。

可使用  [ecc_rsa_attack.py](ecc_rsa_attack.py) 解题。笔者使用另外的RSA_ECC.py解题，是一样的。

使用脚本解得：

```py
RSA_ECC.py

   ______ ______ ______      ____  _____  ___
  / __/ / / __// __/ /     / __ \/ ___/ / _ \
 / _// /_/ / _/ / _// /__  / /_/ / /__  / ___/
/___/\____/___/___/____/   \____/\___/ /_/

        ECC -> RSA Factor Recovery Tool
        CTF helper | SymPy + Python stdlib

--------------------------------------------------------------
[1] 自动选择攻击模块
[2] 手动选择攻击模块
[3] 查看攻击模块说明
[0] 退出
--------------------------------------------------------------
[?] Select: 1

[*] 输入 RSA 参数
[?] RSA N: 0x118aaa1add80bdd0a1788b375e6b04426c50bb3f9cae0b173b382e3723fc858ce7932fb499cd92f5f675d4a2b05d2c575fc685f6cf08a490d6c6a8a6741e8be4572adfcba233da791ccc0aee033677b72788d57004a776909f6d699a0164af514728431b5aed704b289719f09d591f5c1f9d2ed36a58448a9d57567bd232702e9b28f
[?] RSA e: 0x10001
[?] Ciphertext（未知可回车跳过） (可选，回车跳过): 0x3862c872480bdd067c0c68cfee4527a063166620c97cca4c99baff6eb0cf5d42421b8f8d8300df5f8c7663adb5d21b47c8cb4ca5aab892006d7d44a1c5b5f5242d88c6e325064adf9b969c7dfc52a034495fe67b5424e1678ca4332d59225855b7a9cb42db2b1db95a90ab6834395397e305078c5baff78c4b7252d7966365afed9e

[*] 输入 ECC 曲线参数
[?] ECC 曲线素数 P: 0x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
[?] Curve a: -0x3
[?] Curve b: 0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00

[*] ECC 公钥 / 基点 / 私钥（未知可直接回车）
[?] 公钥 Qx (可选，回车跳过):
[?] 公钥 Qy (可选，回车跳过):
[?] 基点 Gx (可选，回车跳过): 0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
[?] 基点 Gy (可选，回车跳过): 0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
[?] 私钥标量 k (可选，回车跳过):

[*] Starting ECC-RSA analysis ...
[+] RSA parameters loaded
[+] ECC parameters loaded
[*] Running ECC Polynomial Attack ...
[*] 正在分解 GF(P) 上的五次多项式 ...
[*] 找到一次因子根 3 个
[+] 多项式根通过全部验证

[*] Recovering RSA private key ...

==============================================================
                        ATTACK SUCCESS
==============================================================
[+] Module : ECC Polynomial Attack
[+] p      = 0xd2a0d1160cfdbe34235f844e8bf30b4f2204b37368ab446758e67c0a60b3ca315c63baaafdf5be26b50a60e13f8e65355d19a2829f348f62fd35b430a3a89014ab
[+] q      = 0x155201c096a4da8ba14caa765b3b4d7be2401bdb68b00efd67b1e6f556d590a383abc75c5f9da8ac7502ed718e4558fe0ea73807355f1c7fda1dbdcc073dac531ad
[+] N      = 0x118aaa1add80bdd0a1788b375e6b04426c50bb3f9cae0b173b382e3723fc858ce7932fb499cd92f5f675d4a2b05d2c575fc685f6cf08a490d6c6a8a6741e8be4572adfcba233da791ccc0aee033677b72788d57004a776909f6d699a0164af514728431b5aed704b289719f09d591f5c1f9d2ed36a58448a9d57567bd232702e9b28f
[+] e      = 0x10001
[+] phi    = 0x118aaa1add80bdd0a1788b375e6b04426c50bb3f9cae0b173b382e3723fc858ce7932fb499cd92f5f675d4a2b05d2c575fc685f6cf08a490d6c6a8a6741e8be4570863bcd03c65c2ade8884b47f27d38f6b47508f2083bcd5b90294b4b67ce84008ed11853ddf34699b6c65d1db6e11cce38b6013af8f225274d6562c320f7f946c38
[+] d      = 0xec38d8e14f6014c724ad9a95d5f66f35ce4c9e4ad4352f457945e596c81620a08f23989a09584665dec286e514fea3d13d02bfa61a01d9a061aa7e1890418abb390cd19228e62fb6a91b6fcdd6e3b74d1376af57f77ec9557c64aeb23691848c38b7073304b33312db8c6d5a267c4aa10eb6c4c36cd46487cfec8214aa819ed85609
[+] RSA factors verified  : p*q==N = True, prime = True
[+] ECC relation verified : True
==============================================================

[*] 正在解密密文 ...
[+] plaintext int   = 22213248727285028633943793440318202913959351359460875904738310012688590666199723984292516995380779218144813661319092052742255379866861271677
[+] plaintext hex   = 7761746576727b666163746f72696e675f706f6c796e6f6d69616c735f6f7665725f66696e6974655f6669656c64735f69735f746f6f5f657a7d
[+] Flag            = watevr{factoring_polynomials_over_finite_fields_is_too_ez}
[+] Attack completed!
```

