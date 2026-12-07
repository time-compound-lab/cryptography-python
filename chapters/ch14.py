"""第14章 格子暗号

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 14 で動かします（第1〜13章を先に動かします）。
"""

# ── 14.2 誤差付きの連立方程式：LWE ────────


def solve_mod(A, b, q):
    """A s = b (mod q) を掃き出し法で解く（A は正方行列）"""
    n = len(A)
    M = [row[:] + [bi] for row, bi in zip(A, b)]
    for col in range(n):
        piv = next(r for r in range(col, n)
                   if M[r][col] % q)
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, q)
        M[col] = [x * inv % q for x in M[col]]
        for r in range(n):
            if r != col and M[r][col]:
                f = M[r][col]
                M[r] = [(x - f * y) % q
                        for x, y in zip(M[r], M[col])]
    return [M[r][n] for r in range(n)]


def centered(x, q):
    """q を法とする数を -q/2 〜 q/2 の範囲に直す"""
    x %= q
    return x - q if x > q // 2 else x


rng = random.Random(32)
n, m, q = 8, 16, 101
A = [[rng.randrange(q) for _ in range(n)]
     for _ in range(m)]
s = [rng.choice([-1, 0, 1]) for _ in range(n)]
b0 = [sum(a * x for a, x in zip(row, s)) % q
      for row in A]
got = solve_mod(A[:n], b0[:n], q)
print("誤差なし:", [centered(x, q) for x in got] == s)


e = [rng.choice([-1, 0, 1]) for _ in range(m)]
b = [(x + y) % q for x, y in zip(b0, e)]
got = solve_mod(A[:n], b[:n], q)
print("誤差あり:", [centered(x, q) for x in got])
print("本当の s:", s)


# ── 14.3 小さすぎる LWE は、格子の道具で解ける ────────


def dot(u, v):
    return sum(x * y for x, y in zip(u, v))


def gram_schmidt(B):
    """基底 B を、互いに直交する向き Bs と係数 mu に分ける"""
    n = len(B)
    Bs = []
    mu = [[0.0] * n for _ in range(n)]
    for i in range(n):
        v = [float(x) for x in B[i]]
        for j in range(i):
            c = dot(B[i], Bs[j]) / dot(Bs[j], Bs[j])
            mu[i][j] = c
            v = [x - c * y for x, y in zip(v, Bs[j])]
        Bs.append(v)
    return Bs, mu


def lll(B, delta=0.99):
    """LLL アルゴリズム：基底 B を短く、直交に近づける"""
    B = [row[:] for row in B]
    Bs, mu = gram_schmidt(B)
    k = 1
    while k < len(B):
        # 長さを減らす（サイズ簡約）
        for j in range(k - 1, -1, -1):
            c = round(mu[k][j])
            if c:
                B[k] = [x - c * y
                        for x, y in zip(B[k], B[j])]
                Bs, mu = gram_schmidt(B)
        lhs = dot(Bs[k], Bs[k])
        prev = dot(Bs[k - 1], Bs[k - 1])
        rhs = (delta - mu[k][k - 1] ** 2) * prev
        if lhs >= rhs:
            k += 1
        else:
            # 入れ替える
            B[k], B[k - 1] = B[k - 1], B[k]
            Bs, mu = gram_schmidt(B)
            k = max(k - 1, 1)
    return B


print(lll([[3, 1], [2, 2]]))


def lwe_lattice(A, b, q):
    """(s, e, 1) が短いベクトルになる格子の基底"""
    n, m = len(A[0]), len(A)
    basis = []
    # s の各成分
    for j in range(n):
        row = [1 if t == j else 0 for t in range(n)]
        row += [(-A[i][j]) % q for i in range(m)]
        basis.append(row + [0])
    # q の倍数を足し引きする分
    for i in range(m):
        row = [0] * n
        row += [q if t == i else 0 for t in range(m)]
        basis.append(row + [0])
    basis.append([0] * n + b + [1])  # b
    return basis


reduced = lll(lwe_lattice(A, b, q))
for v in reduced:
    # 最後の成分が ±1
    if abs(v[-1]) == 1:
        cand = [v[-1] * x for x in v[:n]]
        if cand == s:
            print("秘密 s を見つけた:", cand)
            break


# ── 14.4 ML-KEM の中核（K-PKE）を作る ────────


KQ = 3329       # 係数の法
KN = 256        # 多項式の係数の数
KK = 2          # 行列の大きさ


def pmul(a, b):
    """多項式の掛け算（x^256 = -1、係数は KQ を法として）"""
    c = [0] * (2 * KN)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                c[i + j] += x * y
    return [(c[i] - c[i + KN]) % KQ
            for i in range(KN)]


def padd(a, b):
    return [(x + y) % KQ for x, y in zip(a, b)]


def small(rng, eta):
    """係数が -eta 〜 eta の小さな多項式（中心二項分布）"""
    def one():
        n2 = 2 * eta
        bits = [rng.getrandbits(1) for _ in range(n2)]
        return sum(bits[:eta]) - sum(bits[eta:])
    return [one() % KQ for _ in range(KN)]


def dot_poly(xs, ys):
    """多項式のベクトルの内積"""
    acc = [0] * KN
    for x, y in zip(xs, ys):
        acc = padd(acc, pmul(x, y))
    return acc


def kem_keygen(rng):
    A = [[[rng.randrange(KQ) for _ in range(KN)]
          for _ in range(KK)] for _ in range(KK)]
    s = [small(rng, 3) for _ in range(KK)]
    e = [small(rng, 3) for _ in range(KK)]
    t = [padd(dot_poly(A[i], s), e[i])
         for i in range(KK)]
    return (A, t), s


def kem_encrypt(pk, bits, rng):
    A, t = pk
    r = [small(rng, 3) for _ in range(KK)]
    e1 = [small(rng, 2) for _ in range(KK)]
    # A の転置
    cols = [[A[j][i] for j in range(KK)]
            for i in range(KK)]
    u = [padd(dot_poly(cols[i], r), e1[i])
         for i in range(KK)]
    mu = [(KQ + 1) // 2 * bit for bit in bits]
    v = padd(padd(dot_poly(t, r), small(rng, 2)), mu)
    return u, v


def kem_decrypt(s, ct):
    u, v = ct
    su = dot_poly(s, u)
    w = [(x - y) % KQ for x, y in zip(v, su)]
    return [1 if KQ // 4 < x <= 3 * KQ // 4 else 0
            for x in w]


rng = random.Random(33)
pk, sk = kem_keygen(rng)

# アリスが作る 256 ビット
secret = rng.randbytes(32)
bits = [(secret[i // 8] >> (i % 8)) & 1
        for i in range(KN)]
ct = kem_encrypt(pk, bits, rng)
got = kem_decrypt(sk, ct)
back = bytes(sum(got[8 * i + j] << j
                 for j in range(8))
             for i in range(32))
print("同じ 256 ビットを共有:", back == secret)
print("共通の鍵", sha256(secret).hex()[:32], "…")

# q = 3329 < 2^12 なので、係数は 12 ビット
size_t = KK * KN * 12 // 8
print(f"t は {size_t} バイト")
print(f"A を 32 バイトの種から作れば、公開鍵は "
      f"{size_t + 32} バイト")


worst = 0
for trial in range(5):
    bits = [rng.getrandbits(1) for _ in range(KN)]
    u, v = kem_encrypt(pk, bits, rng)
    su = dot_poly(sk, u)
    w = [(x - y) % KQ for x, y in zip(v, su)]
    for x, bit in zip(w, bits):
        target = (KQ + 1) // 2 * bit
        err = abs(centered(x - target, KQ))
        worst = max(worst, err)
print(f"いちばん大きな誤差 {worst}、許される上限 {KQ // 4}")


# 上の鍵の共有の例の ct を使う
u, v = ct
bad = (u, [(v[0] + 1) % KQ] + v[1:])
print("K-PKE、同じビット:",
      kem_decrypt(sk, bad) == kem_decrypt(sk, ct))


def kem_bytes(ct):
    """暗号文をバイト列に（係数 1 つを 2 バイト）"""
    u, v = ct
    return b"".join(x.to_bytes(2, "big")
                    for p in u + [v] for x in p)


def to_bits(m):
    return [(m[i // 8] >> (i % 8)) & 1
            for i in range(KN)]


def from_bits(bits):
    return bytes(sum(bits[8 * i + j] << j
                     for j in range(8))
                 for i in range(32))


def fo_encaps(pk, rng):
    m = rng.randbytes(32)
    # 乱数を m のハッシュから：同じ m なら同じ ct
    coins = random.Random(sha256(m))
    ct = kem_encrypt(pk, to_bits(m), coins)
    return ct, sha256(m + kem_bytes(ct))


def fo_decaps(pk, sk, z, ct):
    m = from_bits(kem_decrypt(sk, ct))
    coins = random.Random(sha256(m))
    if kem_encrypt(pk, to_bits(m), coins) == ct:
        return sha256(m + kem_bytes(ct))
    # 暗黙的拒否：でたらめに見える鍵を返す
    return sha256(z + kem_bytes(ct))


z = rng.randbytes(32)   # ボブの拒否用の種
ct2, k_alice = fo_encaps(pk, rng)
k_bob = fo_decaps(pk, sk, z, ct2)
print("同じ鍵:", k_bob == k_alice)

u, v = ct2
bad = (u, [(v[0] + 1) % KQ] + v[1:])
k_bad = fo_decaps(pk, sk, z, bad)
print("改ざん後も同じ鍵:", k_bad == k_alice)
