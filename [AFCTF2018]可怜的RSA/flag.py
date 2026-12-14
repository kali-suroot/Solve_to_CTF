import base64

enc_b64 = open("flag.enc", "rb").read()
c = int.from_bytes(base64.b64decode(enc_b64), "big")
print(c)
print("c.bit_length() =", c.bit_length())