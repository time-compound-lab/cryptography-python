"""第7章 ハッシュ関数と MAC

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 7 で動かします（第1〜6章を先に動かします）。
"""

# ── 7.2 SHA-256 を作る ────────


def first_primes(n):
    ps, k = [], 2
    while len(ps) < n:
        if all(k % p for p in ps):
            ps.append(k)
        k += 1
    return ps


def icbrt(n):
    """整数の立方根（切り捨て）を二分探索で"""
    lo, hi = 0, 1 << (n.bit_length() // 3 + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


PRIMES = first_primes(64)
# (p << 96) の立方根 = p の立方根 × 2^32
# その下 32 ビットが、小数部分の最初の 32 ビット
K256 = [icbrt(p << 96) & 0xFFFFFFFF for p in PRIMES]
H256 = [math.isqrt(p << 64) & 0xFFFFFFFF
        for p in PRIMES[:8]]
print(f"{K256[0]:08x} {K256[63]:08x} {H256[0]:08x}")


M32 = 0xFFFFFFFF


def rotr(x, n):
    """32 ビットを右に n ビット回す"""
    return ((x >> n) | (x << (32 - n))) & M32


def compress(state, block):
    """SHA-256 の圧縮関数：64 バイトを内部状態に混ぜる"""
    w = [int.from_bytes(block[i:i + 4], "big")
         for i in range(0, 64, 4)]
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
        s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
        v = w[i - 16] + s0 + w[i - 7] + s1
        w.append(v & M32)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + s1 + ch + K256[i] + w[i]) & M32
        s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & M32
        h, g, f, e = g, f, e, (d + t1) & M32
        d, c, b, a = c, b, a, (t1 + t2) & M32
    new = [a, b, c, d, e, f, g, h]
    return [(x + y) & M32 for x, y in zip(state, new)]


def md_pad(n):
    """長さ n バイトのデータに足す詰め物（80、00…、長さ）"""
    zeros = b"\x00" * ((55 - n) % 64)
    bits = (8 * n).to_bytes(8, "big")
    return b"\x80" + zeros + bits


def sha256(data, state=None, done=0):
    """SHA-256。state と done は 7.4 節で使う"""
    st = list(state or H256)
    msg = data + md_pad(done + len(data))
    for i in range(0, len(msg), 64):
        st = compress(st, msg[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in st)


import hashlib

for data in [b"", b"abc", b"x" * 1000]:
    mine = sha256(data).hex()
    ok = mine == hashlib.sha256(data).hexdigest()
    print(mine[:32], "…", ok)


# ── 7.3 誕生日攻撃 ────────


def first_collision(bits, start=0):
    """ハッシュを bits ビットに切って、最初の衝突を探す"""
    seen = {}
    i = start
    while True:
        d = sha256(i.to_bytes(8, "big"))
        h = int.from_bytes(d, "big") >> (256 - bits)
        if h in seen:
            return seen[h], i, i - start + 1
        seen[h] = i
        i += 1


for bits in (16, 20, 24):
    a, b, tries = first_collision(bits)
    print(f"{bits} ビット  {tries:5} 回目で衝突"
          f"（2^{bits // 2} = {2 ** (bits // 2):5}）")


# ── 7.4 秘密の前置きでは MAC にならない ────────


MAC_KEY = b"k7#q-server-only"       # サーバーだけが知る


def naive_mac(m):
    """やってはいけない MAC：H(鍵 || メッセージ)"""
    return sha256(MAC_KEY + m)


msg = b"user=alice&role=guest"
tag = naive_mac(msg)
print(msg, tag.hex()[:16], "…")


extra = b"&role=admin"
done = len(MAC_KEY) + len(msg)   # 鍵の長さは分かる
glue = md_pad(done)              # サーバーの詰め物
forged = msg + glue + extra      # イブが送るもの

state = [int.from_bytes(tag[i:i + 4], "big")
         for i in range(0, 32, 4)]  # タグ = 内部状態
forged_tag = sha256(extra, state, done + len(glue))

print(forged_tag == naive_mac(forged))
print(forged.endswith(b"&role=admin"))


# ── 7.5 HMAC ────────


import hmac


def hmac_sha256(key, m):
    """HMAC-SHA256（RFC 2104）"""
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")
    inner = sha256(xor(key, b"\x36" * 64) + m)
    return sha256(xor(key, b"\x5c" * 64) + inner)


t = hmac_sha256(MAC_KEY, msg)
std = hmac.new(MAC_KEY, msg, hashlib.sha256).digest()
print(t.hex()[:32], "…", t == std)


# ── 7.6 暗号化してから、MAC を付ける ────────


ENC_KEY = random.Random(11).randbytes(16)
TAG_KEY = random.Random(12).randbytes(32)


def seal(data, iv):
    ct = cbc_encrypt(data, ENC_KEY, iv)
    return ct + hmac_sha256(TAG_KEY, ct)


def etm_oracle(sealed):
    """改ざんを先に調べるサーバー"""
    ct, tag = sealed[:-32], sealed[-32:]
    good = hmac_sha256(TAG_KEY, ct)
    if not hmac.compare_digest(tag, good):
        return False        # パディングを見る前に捨てる
    cbc_decrypt(ct, ENC_KEY)
    return True


# COOKIE は第6章で作った秘密のクッキー
sealed = seal(COOKIE, random.Random(13).randbytes(16))
ct, tag = sealed[:-32], sealed[-32:]
accepted = 0
for g in range(256):    # 暗号文の 1 バイトを改ざん
    tampered = bytearray(ct)
    tampered[-BLOCK - 1] = g
    if bytes(tampered) == ct:
        continue
    if etm_oracle(bytes(tampered) + tag):
        accepted += 1
print(f"受け付けられた改ざん {accepted} / 255")
