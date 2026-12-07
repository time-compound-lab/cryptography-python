"""第3章 完全に安全な暗号

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 3 で動かします（第1〜2章を先に動かします）。
"""

# ── 3.1 文字ではなくビットで考える ────────


def xor(a, b):
    """バイト列 a と b を、1 バイトずつ XOR する"""
    return bytes(x ^ y for x, y in zip(a, b))


m = "HI".encode()
k = bytes([0b10101010, 0b11110000])
c = xor(m, k)
for name, v in [("平文　", m), ("鍵　　", k),
                ("暗号文", c), ("復号　", xor(c, k))]:
    bits = " ".join(f"{b:08b}" for b in v)
    print(name, bits)


# ── 3.2 ワンタイムパッド ────────


import secrets

MSG1 = b"meet me at the north gate at nine tonight"
MSG2 = b"the shipment arrives at the harbor monday"
MSG3 = b"nothing to report, everything is quiet ok"
msg = MSG1
# でたらめな鍵
otp_key = secrets.token_bytes(len(msg))
ct = xor(msg, otp_key)
print(len(msg), "バイト")
print(xor(ct, otp_key).decode())


# ── 3.3 なぜ破れないのか ────────


for g in [MSG1, MSG2, MSG3]:
    # この平文になる鍵
    fake_key = xor(ct, g)
    print(xor(ct, fake_key).decode())


# ── 3.4 鍵を 2 回使うと ────────


m1, m2 = MSG1, MSG2
# 1 本の鍵を
key = random.Random(3).randbytes(len(m1))
# 2 回使った
c1 = xor(m1, key)
c2 = xor(m2, key)

# m1 xor m2（鍵が消える）
both = xor(c1, c2)
crib = b" the "
readable = set(b"abcdefghijklmnopqrstuvwxyz ")
for i in range(len(both) - len(crib) + 1):
    frag = xor(both[i:i + len(crib)], crib)
    if all(ch in readable for ch in frag):
        print(i, frag.decode())


# ── 3.5 短い鍵から長い鍵を作る ────────


server = random.Random(2026)
tokens = [server.getrandbits(32) for _ in range(624)]
# イブには見えない
secret_key = server.getrandbits(128)


def untemper(y):
    """メルセンヌ・ツイスタの出力から、内部の値を戻す"""
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    x = y
    # 左へ 7 ずらした XOR を戻す
    for _ in range(4):
        x = y ^ ((x << 7) & 0x9D2C5680)
    y = x & 0xFFFFFFFF
    x = y
    # y ^= y >> 11 を戻す
    for _ in range(2):
        x = y ^ (x >> 11)
    return x & 0xFFFFFFFF


state = [untemper(t) for t in tokens]
clone = random.Random()
clone.setstate((3, tuple(state + [624]), None))
guess = clone.getrandbits(128)
print(f"秘密の鍵  {secret_key:032x}")
print(f"イブの予測 {guess:032x}")
print("一致:", guess == secret_key)
