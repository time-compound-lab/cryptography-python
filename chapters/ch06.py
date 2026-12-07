"""第6章 暗号利用モード

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 6 で動かします（第1〜5章を先に動かします）。
"""

# ── 6.1 詰め物：パディング ────────


BLOCK = 16


def pad(data):
    """PKCS #7：足りないバイト数 n を n 個足す"""
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def unpad(data):
    """パディングを外す。形が正しくなければ ValueError"""
    if not data or len(data) % BLOCK:
        raise ValueError("長さが正しくない")
    n = data[-1]
    tail = data[-n:]
    ok = 1 <= n <= BLOCK and tail == bytes([n] * n)
    if not ok:
        raise ValueError("パディングが正しくない")
    return data[:-n]


print(pad(b"hello").hex(" "))
print(unpad(pad(b"hello")))


# ── 6.2 そのまま並べる：ECB ────────


def blocks(data):
    return [data[i:i + BLOCK]
            for i in range(0, len(data), BLOCK)]


def ecb_encrypt(data, key):
    return b"".join(aes_encrypt(b, key)
                    for b in blocks(pad(data)))


W, H = 128, 96


def padlock():
    """南京錠の絵（1 点 1 バイト、横 128 × 縦 96）"""
    img = bytearray([240] * (W * H))
    for y in range(H):
        for x in range(W):
            dx, dy = x - 64, y - 42
            dist = (dx * dx + dy * dy) ** 0.5
            ring = 18 <= dist <= 28
            if ring and y <= 46:
                # つる
                img[y * W + x] = 120
            if 32 <= x < 96 and 46 <= y < 88:
                # 本体
                img[y * W + x] = 40
            round_part = dx * dx + (y - 62) ** 2 <= 49
            slot = abs(dx) <= 3 and 62 <= y <= 78
            hole = round_part or slot
            if hole:
                # 鍵穴
                img[y * W + x] = 240
    return bytes(img)


PICTURE = padlock()
IMG_KEY = random.Random(6).randbytes(16)
ecb = ecb_encrypt(PICTURE, IMG_KEY)
plain_kinds = len(set(blocks(PICTURE)))
N_BLOCKS = len(PICTURE) // BLOCK
ecb_kinds = len(set(blocks(ecb)[:N_BLOCKS]))
print(f"ブロックの数 {N_BLOCKS}")
print(f"平文の違うブロック   {plain_kinds} 種類")
print(f"ECB の違うブロック   {ecb_kinds} 種類")


# ── 6.3 前のブロックを混ぜる：CBC ────────


def cbc_encrypt(data, key, iv):
    out, prev = [iv], iv
    for b in blocks(pad(data)):
        prev = aes_encrypt(xor(b, prev), key)
        out.append(prev)
    # IV を先頭に付ける
    return b"".join(out)


def cbc_decrypt(ct, key):
    if len(ct) < 2 * BLOCK or len(ct) % BLOCK:
        raise ValueError("暗号文の長さが正しくない")
    bs = blocks(ct)
    out = [xor(aes_decrypt(c, key), prev)
           for prev, c in zip(bs, bs[1:])]
    return unpad(b"".join(out))


iv = random.Random(7).randbytes(16)
cbc = cbc_encrypt(PICTURE, IMG_KEY, iv)
cbc_kinds = len(set(blocks(cbc)[1:N_BLOCKS + 1]))
print(f"CBC の違うブロック   {cbc_kinds} 種類")
print(cbc_decrypt(cbc, IMG_KEY) == PICTURE)


# ── 6.4 鍵の流れを作る：CTR ────────


def ctr_xor(data, key, nonce):
    """CTR モード（nonce は 8 バイト）"""
    assert len(nonce) == 8
    out = bytearray()
    for i in range(0, len(data), BLOCK):
        n = (i // BLOCK).to_bytes(8, "big")
        stream = aes_encrypt(nonce + n, key)
        out += xor(data[i:i + BLOCK], stream)
    return bytes(out)


nonce = random.Random(8).randbytes(8)
ct = ctr_xor(b"attack at dawn", IMG_KEY, nonce)
print(ct.hex(), ctr_xor(ct, IMG_KEY, nonce))


# ── 6.5 パディングオラクル攻撃 ────────


SERVER_KEY = random.Random(9).randbytes(16)
COOKIE = b"user=alice; role=admin; token=7f3a9c"
iv = random.Random(10).randbytes(16)
CAPTURED = cbc_encrypt(COOKIE, SERVER_KEY, iv)


def oracle(ct):
    """サーバー：パディングが正しいかだけを答える"""
    try:
        cbc_decrypt(ct, SERVER_KEY)
        return True
    except ValueError:
        return False


print(len(CAPTURED), "バイトの暗号文を盗聴した")
print(oracle(CAPTURED))


def recover_block(prev, c):
    """オラクルだけを使って、ブロック c の平文を取り出す"""
    # 中間値 d（後ろから）
    mid = [0] * BLOCK
    for pos in range(BLOCK - 1, -1, -1):
        # 作りたいパディング
        n = BLOCK - pos
        for g in range(256):
            f = bytearray(BLOCK)
            for j in range(pos + 1, BLOCK):
                # 後ろを n に合わせる
                f[j] = mid[j] ^ n
            f[pos] = g
            if not oracle(bytes(f) + c):
                continue
            # 偶然の 02 02 を除く
            if pos == BLOCK - 1:
                f[pos - 1] ^= 1
                if not oracle(bytes(f) + c):
                    continue
            mid[pos] = g ^ n
            break
    return xor(bytes(mid), prev)


bs = blocks(CAPTURED)
found = b"".join(recover_block(p, c)
                 for p, c in zip(bs, bs[1:]))
print(unpad(found))
