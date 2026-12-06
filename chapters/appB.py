"""付録B　演習の解答

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py B で動かします（第1〜16章を先に動かします）。
"""

# ── 第1章 ────────


def by_e(text):
    letters = [c for c in text if c in ALPHA]
    share = letters.count("e") / len(letters)
    return abs(share - 0.127)


short = caesar("attack at dawn", 11)
for label, s in [("長い文", caesar(PLAIN, 11)),
                 ("短い文", short)]:
    k = min(range(26),
            key=lambda k: by_e(caesar(s, -k)))
    print(label, "→ 鍵", k)


for seed in range(1, 5):
    start = freq_guess(SECRET)
    rng = random.Random(seed)
    key, _ = climb(SECRET, start, rng, 500)
    print(f"種 {seed}  合っている字 {accuracy(key):.0%}")


# ── 第2章 ────────


print(crack_vigenere(V_SECRET, 12))


rot = [ROTORS[r][0] for r in ("I", "II", "III")]
ok = True
for p in range(26):
    pos3 = [0, 0, p]
    lamp = [press(c, rot, pos3)[-1]
            for c in range(26)]
    for c in range(26):
        if lamp[lamp[c]] != c or lamp[c] == c:
            ok = False
print(ok)


# ── 第3章 ────────


crib = b" at "
for i in range(len(both) - len(crib) + 1):
    frag = xor(both[i:i + len(crib)], crib)
    if all(ch in readable for ch in frag):
        print(i, frag.decode())


# ── 第4章 ────────


r = random.Random(37)
few = Counter()
for _ in range(500):
    p = r.getrandbits(16)
    c1 = spn_encrypt(p, KEYS)
    c2 = spn_encrypt(p ^ 0x0B00, KEYS)
    if (c1 ^ c2) & 0xF0F0:
        continue
    for k1 in range(16):
        for k3 in range(16):
            d1 = (SBOX_INV[nib(c1, 1) ^ k1]
                  ^ SBOX_INV[nib(c2, 1) ^ k1])
            d3 = (SBOX_INV[nib(c1, 3) ^ k3]
                  ^ SBOX_INV[nib(c2, 3) ^ k3])
            if d1 == 6 and d3 == 6:
                few[(k1, k3)] += 1
for (k1, k3), n in few.most_common(3):
    print(f"?{k1:x}?{k3:x}  {n} 票")


# ── 第5章 ────────


print([a for a in range(256) if S_AES[a] == a])
print([a for a in range(256) if S_AES[a] == a ^ 0xFF])


def aes_no_shift(block, key):
    """ShiftRows を飛ばした AES（演習用）"""
    rk = expand_key(key)
    s = add_key(list(block), rk[0])
    for r in range(1, 11):
        s = [S_AES[b] for b in s]
        if r < 10:
            s = mix_columns(s)
        s = add_key(s, rk[r])
    return bytes(s)


k = bytes(16)
a = aes_no_shift(bytes(16), k)
b = aes_no_shift(bytes([1]) + bytes(15), k)
print([i for i in range(16) if a[i] != b[i]])


k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
p = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
print(aes_encrypt(p, k).hex())


# ── 第6章 ────────


n0 = bytes(8)                       # 同じノンスを 2 回
c1 = ctr_xor(MSG1, IMG_KEY, n0)
c2 = ctr_xor(MSG2, IMG_KEY, n0)
print(xor(c1, c2) == xor(MSG1, MSG2))


# 上書き：oracle を、呼ばれた回数を数える版に一時的に差し替える
calls = 0
real_oracle = oracle


def counting(ct):
    global calls
    calls += 1
    return real_oracle(ct)


oracle = counting
recover_block(bs[0], bs[1])
oracle = real_oracle
print(f"16 バイトで {calls} 回")
print(f"1 バイトあたり {calls / 16:.0f} 回")


# ── 第7章 ────────


print(len(md_pad(55)), len(md_pad(56)))


runs = [first_collision(24, start=s * 10 ** 6)[2]
        for s in range(10)]
print(sum(runs) / len(runs),
      round(math.sqrt(math.pi * 2 ** 24 / 2)))


# ── 第8章 ────────


print(sorted({6 * k % 9 for k in range(9)}))


gens = [g for g in range(1, 23) if order(g, 23) == 22]
print(gens, len(gens), phi(22))


for n in [561, 1105, 1729]:
    fermat = all(pow(a, n - 1, n) == 1
                 for a in range(2, 50)
                 if math.gcd(a, n) == 1)
    print(n, is_probable_prime(n), fermat)


# ── 第10章 ────────


nk, ek, dk = rsa_keygen(1024, random.Random(40))
s1 = pow(6, dk, nk)             # 6 への署名
s2 = pow(7, dk, nk)             # 7 への署名
s12 = s1 * s2 % nk
print(pow(s12, ek, nk) == 42)   # 42 への署名になる


for bits in [250, 254, 258, 300]:
    r = random.Random(bits)
    while True:
        top = 1 << (bits - 1)
        dd = r.getrandbits(bits) | 1 | top
        if math.gcd(dd, phw) == 1:
            break
    ok = wiener(pow(dd, -1, phw), nw) == dd
    print(bits, "ビットの d:", ok)


# ── 第11章 ────────


k, R = 1, pts[0]
while R is not INF:
    R = ec_add(R, pts[0], 0, 97)
    k += 1
print(k)


msg11 = b"firmware v3.55"
r_, s_ = ecdsa_sign(msg11, SIGN_KEY, 12345)
print(ecdsa_verify(msg11, (r_, SECP_N - s_), PUB))


# ── 第12章 ────────


stolen = make_cert(BANK, EVE_PUB, CA_KEY)  # 盗んだ鍵
try:
    client_finish(x, X, EVE_Y, stolen, eve_sig, BANK)
    print("偽の証明書が通ってしまった")
except ValueError as err:
    print(err)


# ── 第13章 ────────


print(factor_by_order(15, 4), factor_by_order(15, 14))


probs = shor_distribution(15, 7, 101)
top = sorted(range(101), key=lambda y: -probs[y])[:6]
for y in sorted(top):
    r = period_from(y, 101, 15, 7)
    print(f"y={y:2}  確率 {probs[y]:.3f}  → 周期 {r}")


# ── 第14章 ────────


e01 = [rng.choice([0, 1]) for _ in range(len(b0))]
b01 = [(x + y) % q for x, y in zip(b0, e01)]
got = solve_mod(A[:8], b01[:8], q)
print([centered(v, q) for v in got] == s)


# ── 第15章 ────────


def sign_no_x(msg, x, rng):
    """X をハッシュに入れない（まずい）シュノア署名"""
    r = rng.randrange(1, SECP_N)
    R = mul(r)
    c = to_int(sha256(point_bytes(R) + msg)) % SECP_N
    return R, (r + c * x) % SECP_N, c


R, s1, c = sign_no_x(b"hello", PEGGY_X, rng)
t = 12345
X2 = add(PEGGY_PUB, mul(t))         # 別の公開鍵
s2 = (s1 + c * t) % SECP_N          # 秘密鍵なしで作る
print(mul(s2) == add(R, mul(c, X2)))


def schnorr_sign_det(msg, x):
    secret = x.to_bytes(32, "big")
    h = to_int(hmac_sha256(secret, msg))
    r = h % (SECP_N - 1) + 1
    R, X = mul(r), mul(x)
    c = to_int(sha256(point_bytes(R) + point_bytes(X)
                      + msg)) % SECP_N
    return R, (r + c * x) % SECP_N


sig = schnorr_sign_det(b"hi", PEGGY_X)
print(schnorr_verify(b"hi", sig, PEGGY_PUB),
      sig == schnorr_sign_det(b"hi", PEGGY_X))


# ── 第16章 ────────


target = sha256(b"7391")            # 漏れたハッシュ値
for i in range(10000):
    guess = f"{i:04d}".encode()
    if sha256(guess) == target:
        print("パスワードは", guess.decode())
        break
