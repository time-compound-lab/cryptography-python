"""第4章 ブロック暗号の作り方

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 4 で動かします（第1〜3章を先に動かします）。
"""

# ── 4.2 小さなブロック暗号を作る ────────


SBOX = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
        0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7]
SBOX_INV = [SBOX.index(v) for v in range(16)]


def sub(x, box=SBOX):
    """16 ビットを 4 ビットずつ S 箱で置き換える"""
    out = 0
    for i in range(4):
        shift = 12 - 4 * i
        out |= box[(x >> shift) & 0xF] << shift
    return out


def perm(x):
    """ビットの並べ替え：4×4 のビットの表を転置する"""
    out = 0
    for i in range(16):
        bit = (x >> (15 - i)) & 1
        j = (i % 4) * 4 + i // 4
        out |= bit << (15 - j)
    return out


def spn_encrypt(p, keys, rounds=4):
    """16 ビットのブロック暗号（keys はラウンド鍵 5 個）"""
    x = p
    for r in range(rounds - 1):
        x = perm(sub(x ^ keys[r]))
    # 最後は並べ替えない
    x = sub(x ^ keys[rounds - 1])
    return x ^ keys[rounds]


rng = random.Random(1)
KEYS = [rng.getrandbits(16) for _ in range(5)]
p = 0x1234
c = spn_encrypt(p, KEYS)
print(f"平文 {p:04x} → 暗号文 {c:04x}")


def avalanche(rounds, trials=2000):
    """平文の 1 ビットを反転したとき、変わるビットの平均"""
    r = random.Random(2)
    total = 0
    for _ in range(trials):
        keys = [r.getrandbits(16) for _ in range(5)]
        p = r.getrandbits(16)
        q = p ^ (1 << r.randrange(16))
        a = spn_encrypt(p, keys, rounds)
        b = spn_encrypt(q, keys, rounds)
        total += bin(a ^ b).count("1")
    return total / trials


for rounds in range(1, 5):
    bits = avalanche(rounds)
    print(f"{rounds} 段  変わるビット {bits:.2f}")


# ── 4.3 差の伝わり方 ────────


def ddt(box):
    """差分分布表：T[入力の差][出力の差] = 組の数"""
    T = [[0] * 16 for _ in range(16)]
    for x in range(16):
        for dx in range(16):
            dy = box[x] ^ box[x ^ dx]
            T[dx][dy] += 1
    return T


T = ddt(SBOX)
head = " ".join(f"{d:x}" for d in range(16))
print("Δx\\Δy  " + head)
for dx in (0x2, 0x4, 0xB):
    row = " ".join(f"{n:x}" if n else "."
                   for n in T[dx])
    print(f"  {dx:x}    {row}")


def before_last(p, keys):
    """4 段目の S 箱に入る直前の値"""
    x = p
    for r in range(3):
        x = perm(sub(x ^ keys[r]))
    return x ^ keys[3]


r = random.Random(3)
hits = Counter()
N = 20000
for _ in range(N):
    keys = [r.getrandbits(16) for _ in range(5)]
    p = r.getrandbits(16)
    q = p ^ 0x0B00
    d = before_last(p, keys) ^ before_last(q, keys)
    hits[d] += 1
for d, n in hits.most_common(3):
    print(f"差 {d:04x}  {n:5} 回  {n / N:.2%}")
print(f"理論値 27/1024 = {27 / 1024:.2%}")


# ── 4.4 最後の段の鍵を取り出す ────────


pairs = []
for _ in range(5000):
    p = rng.getrandbits(16)
    pairs.append((spn_encrypt(p, KEYS),
                  spn_encrypt(p ^ 0x0B00, KEYS)))


def nib(x, i):
    """16 ビットの i 番目（左から 0〜3）の 4 ビット"""
    return (x >> (12 - 4 * i)) & 0xF


votes = Counter()
for c1, c2 in pairs:
    # 1・3 番目に差 → 捨てる
    if (c1 ^ c2) & 0xF0F0:
        continue
    for k1 in range(16):
        for k3 in range(16):
            d1 = (SBOX_INV[nib(c1, 1) ^ k1]
                  ^ SBOX_INV[nib(c2, 1) ^ k1])
            d3 = (SBOX_INV[nib(c1, 3) ^ k3]
                  ^ SBOX_INV[nib(c2, 3) ^ k3])
            if d1 == 6 and d3 == 6:
                votes[(k1, k3)] += 1

for (k1, k3), n in votes.most_common(3):
    print(f"鍵の仮定 ?{k1:x}?{k3:x}  {n:3} 票")
print(f"本当の最後の鍵 {KEYS[4]:04x}")
