"""第13章 ショアのアルゴリズムは何を破るか

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 13 で動かします（第1〜12章を先に動かします）。
"""

# ── 13.1 素因数分解を、周期を探す問題に変える ────────


def factor_by_order(N, a):
    """a の位数から N を分解する（位数は総当たりで求める）"""
    g = math.gcd(a, N)
    if g != 1:
        return g                # 運よく約数を引いた
    r = order(a, N)             # ここが量子で速くなる
    if r % 2:
        return None
    h = pow(a, r // 2, N)
    if h == N - 1:
        return None
    return math.gcd(h - 1, N)


for n_val, a in [(15, 7), (21, 2), (3233, 3)]:
    f = factor_by_order(n_val, a)
    r = order(a, n_val)
    print(f"N={n_val:5}  a={a}  位数 {r:4}  "
          f"約数 {f} × {n_val // f}")


# ── 13.2 量子コンピュータは、周期を見つけるのが得意 ────────


import cmath


def shor_distribution(N, a, Q, x0_value=1):
    """量子の部分のまね：測定で出る値ごとの確率"""
    # a^x mod N を測って x0_value が出たとして、残る x
    xs = [x for x in range(Q)
          if pow(a, x, N) == x0_value]
    amp = 1 / math.sqrt(len(xs))
    probs = []
    for y in range(Q):                  # フーリエ変換
        s = sum(cmath.exp(2j * math.pi * x * y / Q)
                for x in xs)
        probs.append(abs(s * amp / math.sqrt(Q)) ** 2)
    return probs


probs = shor_distribution(15, 7, 256)
peaks = [(y, p) for y, p in enumerate(probs)
         if p > 0.01]
for y, p in peaks:
    print(f"y = {y:3}  確率 {p:.3f}  y/Q = {y}/256")


def period_from(y, Q, N, a):
    """y/Q の近似分数の分母から、a の周期を探す"""
    for _, r in convergents(y, Q):
        if 0 < r < N and pow(a, r, N) == 1:
            return r
    return None


for y, _ in peaks[1:]:
    r = period_from(y, 256, 15, 7)
    print(f"y = {y:3}  → 周期 {r}")
