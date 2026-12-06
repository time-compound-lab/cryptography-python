"""第9章 鍵交換

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 9 で動かします（第1〜8章を先に動かします）。
"""

# ── 9.1 公開の場で、秘密を作る ────────


p, g = 23, 5
a, b = 6, 15                    # それぞれの秘密
A, B = pow(g, a, p), pow(g, b, p)
print(f"アリスが送る A = {A}、ボブが送る B = {B}")
print(f"アリスの計算 {pow(B, a, p)}")
print(f"ボブの計算   {pow(A, b, p)}")


def safe_prime(bits, rng):
    """p = 2q + 1 の形の素数（q も素数）"""
    while True:
        q = random_prime(bits - 1, rng)
        p = 2 * q + 1
        if is_probable_prime(p):
            return p


P_DH = safe_prime(256, random.Random(15))
Q_DH = (P_DH - 1) // 2          # 素数 q
G_DH = 4                        # 2 の 2 乗：位数 q の元
r = random.Random(16)
a = r.randrange(2, Q_DH)
b = r.randrange(2, Q_DH)
A, B = pow(G_DH, a, P_DH), pow(G_DH, b, P_DH)
shared_a, shared_b = pow(B, a, P_DH), pow(A, b, P_DH)
print(len(str(P_DH)), "桁の p")
print(shared_a == shared_b)
key = sha256(shared_a.to_bytes(32, "big"))[:16]
print("AES の鍵", key.hex())


# ── 9.2 イブの問題：離散対数 ────────


def bsgs(g, y, p, n):
    """g^x ≡ y (mod p) となる x（0 ≤ x < n）を探す"""
    m = math.isqrt(n) + 1
    table, x = {}, 1
    for j in range(m):              # ベビーステップ
        table.setdefault(x, j)
        x = x * g % p
    step = pow(g, -m, p)            # g^(-m)
    gamma = y
    for i in range(m):              # ジャイアントステップ
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * step % p
    return None


p40 = random_prime(40, random.Random(17))
secret = random.Random(18).randrange(p40)
y = pow(5, secret, p40)
x = bsgs(5, y, p40, p40 - 1)
print(f"p は {p40.bit_length()} ビット、見つけた x で "
      f"5^x = y か: {pow(5, x, p40) == y}")


# ── 9.3 小さい部分群攻撃 ────────


SMALL = []              # 第7章 PRIMES の小さい素数
prod = 1
for q in PRIMES[1:]:
    SMALL.append(q)
    prod *= q
    if prod > 2 ** 64:
        break

rng = random.Random(19)
while True:         # p - 1 = 2 × 小さな素数の積 × k
    k = rng.getrandbits(160)
    P_BAD = 2 * prod * k + 1
    if is_probable_prime(P_BAD):
        break
BOB_SECRET = random.Random(20).getrandbits(64)


def bob_reply(A):
    """ボブ：届いた A を確かめずに、共通の値から MAC を返す"""
    s = pow(A, BOB_SECRET, P_BAD)
    k = sha256(s.to_bytes(32, "big"))
    return hmac_sha256(k, b"hello")


print(f"p は {P_BAD.bit_length()} ビット")
print(f"p - 1 の小さな素因数 {len(SMALL)} 個"
      f"（{SMALL[0]} から {SMALL[-1]} まで）")


rems = []
for r_ in SMALL:
    while True:                     # 位数 r_ の元を作る
        h = pow(rng.randrange(2, P_BAD - 1),
                (P_BAD - 1) // r_, P_BAD)
        if h != 1:
            break
    reply = bob_reply(h)            # ボブに h を送る
    for t in range(r_):             # 返事に合う t を探す
        s = pow(h, t, P_BAD)
        k = sha256(s.to_bytes(32, "big"))
        if hmac_sha256(k, b"hello") == reply:
            rems.append(t)
            break

found = crt(rems, SMALL)
print(f"ボブの秘密 {BOB_SECRET}")
print(f"イブの答え {found}  一致: {found == BOB_SECRET}")


# ── 9.4 対策 ────────


def valid_public(A, p):
    """A が位数 q の部分群にあるか（p = 2q + 1）"""
    q = (p - 1) // 2
    return 1 < A < p - 1 and pow(A, q, p) == 1


print("本物の A   ", valid_public(A, P_DH))
print("p - 1      ", valid_public(P_DH - 1, P_DH))
print("1          ", valid_public(1, P_DH))
