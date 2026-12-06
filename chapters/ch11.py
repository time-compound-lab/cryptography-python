"""第11章 楕円曲線暗号

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 11 で動かします（第1〜10章を先に動かします）。
"""

# ── 11.1 曲線の上の点 ────────


def curve_points(a, b, p):
    """y^2 = x^3 + ax + b (mod p) の点をすべて集める"""
    squares = {}
    for y in range(p):
        squares.setdefault(y * y % p, []).append(y)
    pts = []
    for x in range(p):
        rhs = (x ** 3 + a * x + b) % p
        for y in squares.get(rhs, []):
            pts.append((x, y))
    return pts


pts = curve_points(0, 7, 97)
print(len(pts), "個の点")
print(pts[:4], "…")


# ── 11.2 点の足し算 ────────


INF = None                              # 無限遠点


def ec_add(P, Q, a, p):
    """楕円曲線の点の足し算"""
    if P is INF:
        return Q
    if Q is INF:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return INF                      # P + (-P)
    if P == Q:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p)
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p)
    lam %= p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


P, Q = pts[0], pts[3]
R = ec_add(P, Q, 0, 97)
print(P, "+", Q, "=", R, R in pts)


# ── 11.3 何回足したか：楕円曲線の離散対数 ────────


def ec_mul(k, P, a, p):
    """スカラー倍 kP（2 倍と足し算をくり返す）"""
    R = INF
    while k:
        if k & 1:
            R = ec_add(R, P, a, p)
        P = ec_add(P, P, a, p)
        k >>= 1
    return R


SECP_P = 2 ** 256 - 2 ** 32 - 977
SECP_A, SECP_B = 0, 7
SECP_G = (
    int("79BE667EF9DCBBAC55A06295CE870B07"
        "029BFCDB2DCE28D959F2815B16F81798", 16),
    int("483ADA7726A3C4655DA4FBFC0E1108A8"
        "FD17B448A68554199C47D08FFB10D4B8", 16))
SECP_N = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
             "BAAEDCE6AF48A03BBFD25E8CD0364141", 16)


def on_curve(P):
    x, y = P
    return (y * y - x ** 3 - SECP_B) % SECP_P == 0


def mul(k, P=SECP_G):
    return ec_mul(k, P, SECP_A, SECP_P)


print("G は曲線の上:", on_curve(SECP_G))
print("nG は無限遠点:", mul(SECP_N) is INF)
print(f"2G の x 座標 {mul(2)[0]:064x}"[:40], "…")


# ── 11.4 楕円曲線ディフィー＝ヘルマン ────────


rng = random.Random(28)
a_sec = rng.randrange(1, SECP_N)
b_sec = rng.randrange(1, SECP_N)
A_pub, B_pub = mul(a_sec), mul(b_sec)
s1, s2 = mul(a_sec, B_pub), mul(b_sec, A_pub)
print(s1 == s2)
print(f"共通の点の x 座標 {s1[0]:x}"[:44], "…")


# ── 11.5 ECDSA：楕円曲線の署名 ────────


def ecdsa_sign(msg, d, k):
    """ECDSA の署名（k は署名ごとの秘密の乱数）"""
    z = to_int(sha256(msg)) % SECP_N
    r = mul(k)[0] % SECP_N
    s = pow(k, -1, SECP_N) * (z + r * d) % SECP_N
    return r, s


def ecdsa_verify(msg, sig, Q):
    r, s = sig
    if not (1 <= r < SECP_N and 1 <= s < SECP_N):
        return False
    if Q is INF or not on_curve(Q):
        return False
    z = to_int(sha256(msg)) % SECP_N
    w = pow(s, -1, SECP_N)
    u1, u2 = z * w % SECP_N, r * w % SECP_N
    X = ec_add(mul(u1), mul(u2, Q), SECP_A, SECP_P)
    return X is not INF and X[0] % SECP_N == r


rng = random.Random(29)
SIGN_KEY = rng.randrange(1, SECP_N)
PUB = mul(SIGN_KEY)
sig = ecdsa_sign(b"firmware v3.55", SIGN_KEY,
                 rng.randrange(1, SECP_N))
print(ecdsa_verify(b"firmware v3.55", sig, PUB))
print(ecdsa_verify(b"firmware v9.99", sig, PUB))


# ── 11.6 同じ乱数で 2 回署名すると ────────


K_FIXED = rng.randrange(1, SECP_N)  # k が固定
m1, m2 = b"game A v1.00", b"system update 3.15"
r1, s1 = ecdsa_sign(m1, SIGN_KEY, K_FIXED)
r2, s2 = ecdsa_sign(m2, SIGN_KEY, K_FIXED)
print("r が同じ:", r1 == r2)

# 公開されている署名 2 つだけから、秘密鍵を計算する
z1 = to_int(sha256(m1)) % SECP_N
z2 = to_int(sha256(m2)) % SECP_N
k = (z1 - z2) * pow(s1 - s2, -1, SECP_N) % SECP_N
d = (s1 * k - z1) * pow(r1, -1, SECP_N) % SECP_N
print("秘密鍵を当てた:", d == SIGN_KEY)

k_new = random.Random(30).randrange(1, SECP_N)
forged = ecdsa_sign(b"homebrew app", d, k_new)
print("偽のソフトの署名が通る:",
      ecdsa_verify(b"homebrew app", forged, PUB))
