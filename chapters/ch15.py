"""第15章 ゼロ知識証明

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 15 で動かします（第1〜14章を先に動かします）。
"""

# ── 15.2 シュノアの識別 ────────


def add(P, Q):
    """secp256k1 の点の足し算"""
    return ec_add(P, Q, SECP_A, SECP_P)


def schnorr_round(x, X, rng, cheat=False):
    """シュノアの識別を 1 回行い、通ったかを返す"""
    # x を知らないペギー
    if cheat:
        guess_c = rng.randrange(SECP_N)
        s = rng.randrange(SECP_N)
        # 問いかけを guess_c と当て推量して、R を逆算する
        neg = mul(SECP_N - guess_c, X)
        R = add(mul(s), neg)
    else:
        r = rng.randrange(1, SECP_N)
        R = mul(r)
    # ヴィクターの問いかけ
    c = rng.randrange(SECP_N)
    if not cheat:
        s = (r + c * x) % SECP_N
    lhs = mul(s)
    rhs = add(R, mul(c, X))
    return lhs == rhs


rng = random.Random(34)
PEGGY_X = rng.randrange(1, SECP_N)
PEGGY_PUB = mul(PEGGY_X)
honest = sum(schnorr_round(PEGGY_X, PEGGY_PUB, rng)
             for _ in range(5))
liar = sum(schnorr_round(None, PEGGY_PUB, rng,
                        cheat=True)
           for _ in range(5))
print(f"正直なペギー 5 回中 {honest} 回通った")
print(f"x を知らない人 5 回中 {liar} 回通った")


# ── 15.3 何も漏れない理由 ────────


def simulate(X, rng):
    """x を知らずに、本物と見分けのつかないやり取りを作る"""
    c = rng.randrange(SECP_N)
    s = rng.randrange(SECP_N)
    # sG - cX
    R = add(mul(s), mul(SECP_N - c, X))
    return R, c, s


R, c, s_ = simulate(PEGGY_PUB, rng)
ok = mul(s_) == add(R, mul(c, PEGGY_PUB))
print("x を知らずに作ったやり取りも、確認を通る:", ok)


# ── 15.4 同じ約束で 2 回答えると ────────


# r を使い回す
r = rng.randrange(1, SECP_N)
c1, c2 = rng.randrange(SECP_N), rng.randrange(SECP_N)
s1 = (r + c1 * PEGGY_X) % SECP_N
s2 = (r + c2 * PEGGY_X) % SECP_N
x = (s1 - s2) * pow(c1 - c2, -1, SECP_N) % SECP_N
print("秘密 x を取り出せた:", x == PEGGY_X)


# ── 15.5 問いかけをハッシュにする：署名 ────────


def schnorr_sign(msg, x, rng):
    r = rng.randrange(1, SECP_N)
    R = mul(r)
    X = mul(x)
    c = to_int(sha256(point_bytes(R) + point_bytes(X)
                      + msg)) % SECP_N
    return R, (r + c * x) % SECP_N


def schnorr_verify(msg, sig, X):
    R, s = sig
    # 第11章の ecdsa_verify と同じく、届いた値を先に確かめる
    if R is INF or not on_curve(R):
        return False
    if X is INF or not on_curve(X):
        return False
    if not 0 < s < SECP_N:
        return False
    c = to_int(sha256(point_bytes(R) + point_bytes(X)
                      + msg)) % SECP_N
    return mul(s) == add(R, mul(c, X))


sig = schnorr_sign(b"send 1 btc to bob", PEGGY_X, rng)
for m in [b"send 1 btc to bob", b"send 9 btc to eve"]:
    print(m, schnorr_verify(m, sig, PEGGY_PUB))
