"""第8章 剰余の世界

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 8 で動かします（第1〜7章を先に動かします）。
"""

# ── 8.2 ユークリッドの互除法と逆元 ────────


def egcd(a, b):
    """(g, x, y)：g = gcd(a, b) = a*x + b*y"""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a, n):
    """a の逆元（n を法として）"""
    g, x, _ = egcd(a, n)
    if g != 1:
        raise ValueError(f"{a} と {n} は互いに素でない")
    return x % n


print(egcd(240, 46))
print(modinv(17, 3120), 17 * modinv(17, 3120) % 3120)
# Python 3.8 からは pow でも
print(pow(17, -1, 3120))


# ── 8.3 大きなべき乗を速く ────────


def power(a, e, n):
    """a^e mod n（繰り返し 2 乗法）"""
    result = 1
    a %= n
    while e:
        # このビットが 1 なら掛ける
        if e & 1:
            result = result * a % n
        # a, a^2, a^4, a^8, ...
        a = a * a % n
        e >>= 1
    return result


# 39 桁の素数
n = 2 ** 127 - 1
# 101 桁の指数
e = 10 ** 100
print(power(3, e, n) == pow(3, e, n))
print(f"掛け算の回数 およそ {2 * e.bit_length()} 回")


# ── 8.4 フェルマーの小定理とオイラーの定理 ────────


p = 23
for a in [2, 5, 7, 22]:
    print(f"{a}^{p - 1} mod {p} = {pow(a, p - 1, p)}")


def phi(n):
    """オイラーのファイ関数（小さい n 用に数え上げる）"""
    return sum(1 for a in range(1, n + 1)
               if math.gcd(a, n) == 1)


n = 61 * 53
print(phi(n), (61 - 1) * (53 - 1))
print(pow(42, phi(n), n))


# ── 8.5 中国剰余定理 ────────


def crt(rems, mods):
    """中国剰余定理：余りが rems になる数"""
    N = math.prod(mods)
    x = 0
    for r, m in zip(rems, mods):
        Mi = N // m
        x += r * Mi * modinv(Mi, m)
    return x % N


print(crt([2, 3, 2], [3, 5, 7]))


# ── 8.6 元の位数と生成元 ────────


def order(g, p):
    """g の位数：g^k ≡ 1 (mod p) となる最小の k"""
    k, x = 1, g % p
    while x != 1:
        x = x * g % p
        k += 1
    return k


p = 23
for g in [2, 3, 5, 22]:
    k = order(g, p)
    seq = [pow(g, i, p) for i in range(1, k + 1)]
    shown = " ".join(map(str, seq))
    if k == p - 1:
        shown = "1〜22 を全部通る"
    print(f"g={g:2}  位数 {k:2}  {shown}")


# ── 8.7 素数を作る ────────


def is_probable_prime(n, rounds=40, rng=None):
    """ミラー＝ラビン判定法（誤り 4^-rounds 以下）"""
    if n < 2:
        return False
    # 第7章で作った小さい素数で割る
    for p in PRIMES[:20]:
        if n % p == 0:
            return n == p
    rng = rng or random.Random(0)
    d, s = n - 1, 0
    # n - 1 = 2^s × d に分ける
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            # break せずに終わった＝確かに合成数
            return False
    # たぶん素数
    return True


def random_prime(bits, rng):
    """bits ビットの（たぶん）素数を作る"""
    while True:
        # 最上位のビット
        top = 1 << (bits - 1)
        n = rng.getrandbits(bits) | top | 1
        if is_probable_prime(n):
            return n


print(is_probable_prime(2 ** 127 - 1))
print(is_probable_prime(561))
p512 = random_prime(512, random.Random(14))
print(len(str(p512)), "桁の素数", str(p512)[:30], "…")


print([pow(2, 35 * 2 ** i, 561) for i in range(4)])
