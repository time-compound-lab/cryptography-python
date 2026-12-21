"""第5章 AES を作る

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 5 で動かします（第1〜4章を先に動かします）。
"""

# ── 5.2 バイトの掛け算：有限体 GF(2^8) ────────


def gmul(a, b):
    """GF(2^8) の掛け算（m(x) で割った余り）"""
    p = 0
    while b:
        if b & 1:
            # a を足す
            p ^= a
        # a に x を掛ける
        a <<= 1
        if a & 0x100:
            # 8 次の項 → m(x) を引く
            a ^= 0x11B
        b >>= 1
    return p


def ginv(a):
    """逆元：a^254（0 の逆元は 0 とする）"""
    r = 1
    for _ in range(254):
        r = gmul(r, a)
    return r if a else 0


print(f"57 × 83 = {gmul(0x57, 0x83):02x}")
print(f"53 の逆元 = {ginv(0x53):02x}")
print(f"53 × ca = {gmul(0x53, 0xCA):02x}")


# ── 5.3 S 箱を作る ────────


def rotl8(x, n):
    """1 バイトを左に n ビット回す"""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def make_sbox():
    box = []
    for a in range(256):
        b = ginv(a)
        s = b ^ 0x63
        for n in range(1, 5):
            s ^= rotl8(b, n)
        box.append(s)
    return box


S_AES = make_sbox()
INV_S = [S_AES.index(v) for v in range(256)]
print(f"S[00] = {S_AES[0x00]:02x}")
print(f"S[53] = {S_AES[0x53]:02x}")


best = 0
for dx in range(1, 256):
    out = Counter(S_AES[x] ^ S_AES[x ^ dx]
                  for x in range(256))
    best = max(best, max(out.values()))
print(f"差分分布表のいちばん大きな値 {best} / 256")


# ── 5.4 四つの操作 ────────


def shift_rows(s, sign=1):
    """r 行目を r 個左に回す（sign=-1 で右に戻す）"""
    return [s[r + 4 * ((c + sign * r) % 4)]
            for c in range(4) for r in range(4)]


def mix_columns(s, m=(2, 3, 1, 1)):
    """列ごとに 4 バイトを混ぜる（m を変えると逆の計算）"""
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for i in range(4):
                v ^= gmul(m[i], col[(r + i) % 4])
            out.append(v)
    return out


def add_key(s, k):
    return [a ^ b for a, b in zip(s, k)]


# ── 5.5 鍵を広げる ────────


RCON = [0x01, 0x02, 0x04, 0x08, 0x10,
        0x20, 0x40, 0x80, 0x1B, 0x36]


def expand_key(key):
    """16 バイトの鍵から、ラウンド鍵 11 個を作る"""
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            # 1 バイト回す
            t = t[1:] + t[:1]
            # S 箱
            t = [S_AES[b] for b in t]
            # 段ごとの定数
            t[0] ^= RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], [])
            for r in range(11)]


# ── 5.6 組み立てて、標準と照らし合わせる ────────


def aes_encrypt(block, key):
    """AES-128 で 16 バイトを暗号化する"""
    assert len(block) == 16 and len(key) == 16
    rk = expand_key(key)
    s = add_key(list(block), rk[0])
    for r in range(1, 11):
        s = [S_AES[b] for b in s]
        s = shift_rows(s)
        if r < 10:
            s = mix_columns(s)
        s = add_key(s, rk[r])
    return bytes(s)


# FIPS 197（2001 年の初版）付録 C.1 の例
# 00 01 02 ... 0f
key = bytes(range(16))
pt = bytes.fromhex("0011223344556677"
                   "8899aabbccddeeff")
ct = aes_encrypt(pt, key)
print("暗号文", ct.hex())
print("標準  ", "69c4e0d86a7b0430d8cdb78070b4c55a")


def aes_decrypt(block, key):
    """AES-128 で 16 バイトを復号する（暗号化の逆順）"""
    assert len(block) == 16 and len(key) == 16
    rk = expand_key(key)
    s = add_key(list(block), rk[10])
    for r in range(9, -1, -1):
        s = shift_rows(s, -1)
        s = [INV_S[b] for b in s]
        s = add_key(s, rk[r])
        if r > 0:
            s = mix_columns(s, (14, 11, 13, 9))
    return bytes(s)


print("復号  ", aes_decrypt(ct, key).hex())


r = random.Random(5)
flips = []
for _ in range(200):
    k = r.randbytes(16)
    p = bytearray(r.randbytes(16))
    a = aes_encrypt(bytes(p), k)
    p[r.randrange(16)] ^= 1 << r.randrange(8)
    b = aes_encrypt(bytes(p), k)
    flips.append(sum(bin(x ^ y).count("1")
                     for x, y in zip(a, b)))
print(f"平均 {sum(flips) / len(flips):.1f} ビット"
      f"（最少 {min(flips)}、最多 {max(flips)}）")
