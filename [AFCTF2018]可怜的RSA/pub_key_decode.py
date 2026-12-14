# -*- coding: utf-8 -*-
"""
RSA PUBLIC key PKCS#8 解析
"""
import base64

PEM = """-----BEGIN PUBLIC KEY-----
MIIBJDANBgkqhkiG9w0BAQEFAAOCAREAMIIBDAKCAQMlsYv184kJfRcjeGa7Uc/4
3pIkU3SevEA7CZXJfA44bUbBYcrf93xphg2uR5HCFM+Eh6qqnybpIKl3g0kGA4rv
tcMIJ9/PP8npdpVE+U4Hzf4IcgOaOmJiEWZ4smH7LWudMlOekqFTs2dWKbqzlC59
NeMPfu9avxxQ15fQzIjhvcz9GhLqb373XDcn298ueA80KK6Pek+3qJ8YSjZQMrFT
+EJehFdQ6yt6vALcFc4CB1B6qVCGO7hICngCjdYpeZRNbGM/r6ED5Nsozof1oMbt
Si8mZEJ/Vlx3gathkUVtlxx/+jlScjdM7AFV5fkRidt0LkwosDoPoRz/sDFz0qTM
5q5TAgMBAAE=
-----END PUBLIC KEY-----"""


def parse_tlv(data, pos=0):
    """解析一个 DER TLV，返回 (tag, value_bytes, new_pos)"""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n_len = length & 0x7f
        length = int.from_bytes(data[pos:pos + n_len], "big")
        pos += n_len
    return tag, data[pos:pos + length], pos + length


def parse_rsa_pubkey(pem_text):
    # 1. 去掉头尾和换行，Base64 解码
    b64 = "".join(
        line.strip()
        for line in pem_text.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    )
    der = base64.b64decode(b64)

    # 2. 顶层 SEQUENCE
    tag, outer, _ = parse_tlv(der)
    assert tag == 0x30, "顶层必须是 SEQUENCE"

    # 3. 第一个元素：AlgorithmIdentifier（不关心内容，跳过）
    tag, alg, pos = parse_tlv(outer, 0)
    assert tag == 0x30

    # 4. 第二个元素：BIT STRING
    tag, bitstr, _ = parse_tlv(outer, pos)
    assert tag == 0x03, "第二个元素必须是 BIT STRING"
    assert bitstr[0] == 0x00, "BIT STRING 首个字节应为 0（unused bits）"

    # BIT STRING 内容是完整的 RSAPublicKey DER 编码
    rsa_der = bitstr[1:]

    # 5. RSAPublicKey ::= SEQUENCE { INTEGER n, INTEGER e }
    tag, rsa_seq, _ = parse_tlv(rsa_der)
    assert tag == 0x30

    tag, n_bytes, pos = parse_tlv(rsa_seq, 0)
    assert tag == 0x02, "n 应为 INTEGER"

    tag, e_bytes, _ = parse_tlv(rsa_seq, pos)
    assert tag == 0x02, "e 应为 INTEGER"

    # DER INTEGER 是带符号大端；RSA 参数为正数，直接无符号读也对
    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    return n, e


if __name__ == "__main__":
    n, e = parse_rsa_pubkey(PEM)
    print("n =", n)
    print("e =", e)
    print("n(hex) =", hex(n))
    print("n 字节数 =", (n.bit_length() + 7) // 8)
    print("n 位长 =", n.bit_length())

# n=79832181757332818552764610761349592984614744432279135328398999801627880283610900361281249973175805069916210179560506497075132524902086881120372213626641879468491936860976686933630869673826972619938321951599146744807653301076026577949579618331502776303983485566046485431039541708467141408260220098592761245010678592347501894176269580510459729633673468068467144199744563731826362102608811033400887813754780282628099443490170016087838606998017490456601315802448567772411623826281747245660954245413781519794295336197555688543537992197142258053220453757666537840276416475602759374950715283890232230741542737319569819793988431443
# p=3133337
# q=25478326064937419292200172136399497719081842914528228316455906211693118321971399936004729134841162974144246271486439695786036588117424611881955950996219646807378822278285638261582099108339438949573034101215141156156408742843820048066830863814362379885720395082318462850002901605689761876319151147352730090957556940842144299887394678743607766937828094478336401159449035878306853716216548374273462386508307367713112073004011383418967894930554067582453248981022011922883374442736848045920676341361871231787163441467533076890081721882179369168787287724769642665399992556052144845878600126283968890273067575342061776244939