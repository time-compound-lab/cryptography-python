"""第10章 RSA

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 10 で動かします（第1〜9章を先に動かします）。
"""

# ── 10.1 小さな数で ────────


n, e, d = 61 * 53, 17, 2753
m = 65
c = pow(m, e, n)
print(f"暗号文 {c}、復号 {pow(c, d, n)}")


# ── 10.2 なぜ秘密鍵でしか戻せないのか ────────


def rsa_keygen(bits, rng, e=65537):
    """RSA の鍵 (n, e, d) を作る"""
    while True:
        p = random_prime(bits // 2, rng)
        q = random_prime(bits // 2, rng)
        phi_n = (p - 1) * (q - 1)
        n = p * q
        if (p != q and n.bit_length() == bits
                and math.gcd(e, phi_n) == 1):
            return n, e, pow(e, -1, phi_n)


N, E, D = rsa_keygen(2048, random.Random(21))
print(f"n は {N.bit_length()} ビット"
      f"（{len(str(N))} 桁）")


def to_int(b):
    return int.from_bytes(b, "big")


def to_bytes(x):
    size = (x.bit_length() + 7) // 8
    return x.to_bytes(size, "big")


ct = pow(to_int(b"attack at dawn"), E, N)
print(to_bytes(pow(ct, D, N)))


def pollard_rho(n):
    """n の約数を 1 つ探す。(約数, かかった歩数)"""
    steps = 0
    # 失敗したら c を変えてやり直す
    for c in range(1, 100):
        x = y = 2
        g = 1
        while g == 1:
            # x は 1 歩、y は 2 歩進む
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            g = math.gcd(x - y, n)
            steps += 1
        if g != n:
            return g, steps


print(pollard_rho(3233))

# アリスが 80 ビットの鍵を作る（イブは d を知らない）
pub_n, pub_e, _ = rsa_keygen(80, random.Random(28))
stolen = pow(to_int(b"attack!"), pub_e, pub_n)

# イブ：公開鍵 (n, e) と暗号文だけから
f_p, steps = pollard_rho(pub_n)
f_q = pub_n // f_p
d_eve = pow(pub_e, -1, (f_p - 1) * (f_q - 1))
print(pub_n)
print(f"  = {f_p} × {f_q}")
print(to_bytes(pow(stolen, d_eve, pub_n)))


rng = random.Random(28)
for bits in [40, 60, 80]:
    total = 0
    for _ in range(10):
        weak_n = rsa_keygen(bits, rng)[0]
        total += pollard_rho(weak_n)[1]
    print(f"{bits} ビット  平均 {total // 10:7,} 歩")


# ── 10.3 署名 ────────


def rsa_sign(msg, n, d):
    h = to_int(sha256(msg))
    return pow(h, d, n)


def rsa_verify(msg, sig, n, e):
    return pow(sig, e, n) == to_int(sha256(msg))


sig = rsa_sign(b"pay bob 100 yen", N, D)
print(rsa_verify(b"pay bob 100 yen", sig, N, E))
print(rsa_verify(b"pay bob 900 yen", sig, N, E))


# ── 10.4 教科書どおりの RSA を破る ────────


# 送られた暗号文
answer = pow(to_int(b"no"), E, N)
for guess in [b"yes", b"no"]:
    if pow(to_int(guess), E, N) == answer:
        print("中身は", guess)


n3, e3, d3 = rsa_keygen(2048, random.Random(22), e=3)
c3 = pow(to_int(b"top secret"), e3, n3)
print(to_bytes(icbrt(c3)))


msg = b"the meeting is moved to friday at noon. " * 3
keys = [rsa_keygen(1024, random.Random(23 + i), e=3)
        for i in range(3)]
cts = [pow(to_int(msg), 3, k[0]) for k in keys]
cube = crt(cts, [k[0] for k in keys])
print(to_bytes(icbrt(cube))[:40])


# 「100 円払う」
c = pow(100, E, N)
# イブが書き換える
c2 = c * pow(2, E, N) % N
print(pow(c2, D, N))


# ── 10.5 秘密鍵が小さすぎると ────────


def convergents(a, b):
    """a/b の連分数の近似分数 (分子, 分母) を順に出す"""
    h0, h1, k0, k1 = 0, 1, 1, 0
    while b:
        t = a // b
        a, b = b, a - t * b
        h0, h1 = h1, t * h1 + h0
        k0, k1 = k1, t * k1 + k0
        yield h1, k1


print(list(convergents(17, 3120)))


def wiener(e, n):
    """d が小さすぎる RSA の鍵から、d を求める"""
    for k, d in convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi_n = (e * d - 1) // k
        # = p + q
        s = n - phi_n + 1
        # (p - q)^2
        disc = s * s - 4 * n
        root = math.isqrt(max(disc, 0))
        if disc >= 0 and root * root == disc:
            return d
    return None


rng = random.Random(26)
p, q = random_prime(512, rng), random_prime(512, rng)
nw, phw = p * q, (p - 1) * (q - 1)
while True:
    # 小さすぎる d
    dw = rng.getrandbits(250) | 1
    if math.gcd(dw, phw) == 1:
        break
ew = pow(dw, -1, phw)
print(f"n は {nw.bit_length()} ビット、"
      f"d は {dw.bit_length()} ビット")
print("公開鍵だけから d を当てた:", wiener(ew, nw) == dw)


# ── 10.6 OAEP：でたらめを混ぜて詰める ────────


# SHA-256 の長さ
H_LEN = 32


def mgf1(seed, length):
    out = b""
    for i in range((length + H_LEN - 1) // H_LEN):
        out += sha256(seed + i.to_bytes(4, "big"))
    return out[:length]


def oaep_encrypt(msg, n, e, rng):
    k = (n.bit_length() + 7) // 8
    max_len = k - 2 * H_LEN - 2
    if len(msg) > max_len:
        raise ValueError("メッセージが長すぎる")
    ps = b"\x00" * (max_len - len(msg))
    db = sha256(b"") + ps + b"\x01" + msg
    seed = rng.randbytes(H_LEN)
    masked_db = xor(db, mgf1(seed, len(db)))
    masked_seed = xor(seed, mgf1(masked_db, H_LEN))
    em = b"\x00" + masked_seed + masked_db
    return pow(to_int(em), e, n)


def oaep_decrypt(c, n, d):
    if not (0 <= c < n):
        raise ValueError("暗号文が範囲外")
    k = (n.bit_length() + 7) // 8
    em = pow(c, d, n).to_bytes(k, "big")
    masked_seed = em[1:1 + H_LEN]
    masked_db = em[1 + H_LEN:]
    seed = xor(masked_seed, mgf1(masked_db, H_LEN))
    db = xor(masked_db, mgf1(seed, len(masked_db)))
    rest = db[H_LEN:].lstrip(b"\x00")
    hash_ok = hmac.compare_digest(
        db[:H_LEN], sha256(b""))
    if (em[0] != 0 or not hash_ok
            or rest[:1] != b"\x01"):
        raise ValueError("詰め物が正しくない")
    return rest[1:]


rng = random.Random(27)
c1 = oaep_encrypt(b"no", N, E, rng)
c2 = oaep_encrypt(b"no", N, E, rng)
print("同じ平文の暗号文が違う:", c1 != c2)
print(oaep_decrypt(c1, N, D))
try:
    oaep_decrypt(c1 * pow(2, E, N) % N, N, D)
except ValueError as err:
    print("書き換えた暗号文:", err)
