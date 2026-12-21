"""『暗号理論入門』のコード（第1〜16章を本の順に）。

実行：python3 crypto.py（標準ライブラリだけ。全部で 20 秒ほど）
本の実行結果と同じものが、本の順に表示されます。
"""


# ==================================================
# 第1章 暗号とは何か
# ==================================================

# ── 1.1 平文・鍵・暗号文 ────────


import string

# "abc...z"
ALPHA = string.ascii_lowercase


def caesar(text, k):
    """シーザー暗号：英字を k 文字ずらす"""
    out = []
    for c in text:
        if c in ALPHA:
            i = (ALPHA.index(c) + k) % 26
            out.append(ALPHA[i])
        else:
            out.append(c)
    return "".join(out)


c = caesar("attack at dawn", 3)
print(c)
print(caesar(c, -3))


# ── 1.2 鍵を全部試す ────────


PLAIN = (
    "the enemy knows the system. this was the "
    "advice of auguste kerckhoffs, and it is "
    "still the first rule of cryptography. a "
    "cipher must stay secure even when the "
    "attacker knows exactly how it works. only "
    "the key may be secret. if the safety of a "
    "message depends on hiding the method, then "
    "one careless engineer or one stolen laptop "
    "is enough to break it forever. a good key, "
    "on the other hand, can be replaced in a "
    "minute. for this reason modern ciphers are "
    "published, studied and attacked in public "
    "for many years before anyone trusts them. "
    "the ciphers in the first part of this book "
    "fail that test, and we will see exactly why. "
    "they hide the letters but not the patterns "
    "of the language, and the patterns are where "
    "the attack begins.")

# 英語の文章で、各文字が出る割合（%）
EN_FREQ = dict(zip(ALPHA, [
    8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0,
    0.15, 0.77, 4.0, 2.4, 6.7, 7.5, 1.9, 0.095, 6.0,
    6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]))


from collections import Counter


def chi2(text):
    """英語の文字の出方との違い（小さいほど英語らしい）"""
    letters = [c for c in text if c in ALPHA]
    n, count = len(letters), Counter(letters)
    total = 0.0
    for c in ALPHA:
        expect = n * EN_FREQ[c] / 100
        total += (count[c] - expect) ** 2 / expect
    return total


secret = caesar(PLAIN, 11)
print(secret[:32])
ranked = sorted((chi2(caesar(secret, -k)), k)
                for k in range(26))
for val, k in ranked[:3]:
    head = caesar(secret, -k)[:15]
    print(f"鍵 {k:2}  カイ二乗 {val:7.1f}  {head}")


# ── 1.3 鍵を増やす：換字暗号 ────────


import math
import random


def make_key(rng):
    """換字暗号の鍵：アルファベットの並べ替え"""
    perm = list(ALPHA)
    rng.shuffle(perm)
    return dict(zip(ALPHA, perm))


def subst(text, key):
    """表 key で 1 文字ずつ置き換える"""
    return "".join(key.get(c, c) for c in text)


KEY = make_key(random.Random(1))
SECRET = subst(PLAIN, KEY)
print(SECRET[:44])
print(f"鍵の数 {math.factorial(26):,}")


# ── 1.4 頻度分析で破る ────────


EN_ORDER = "etaoinshrdlcumwfgypbvkjxqz"


def freq_guess(ct):
    """暗号文の多い順の文字を、英語の多い順の文字に当てる"""
    count = Counter(c for c in ct if c in ALPHA)
    order = [c for c, _ in count.most_common()]
    order += [c for c in ALPHA if c not in count]
    return dict(zip(order, EN_ORDER))


def accuracy(guess):
    """平文と一字一字比べて、合っている割合"""
    text = subst(SECRET, guess)
    same = sum(a == b for a, b in zip(text, PLAIN))
    return same / len(PLAIN)


guess = freq_guess(SECRET)
print(subst(SECRET, guess)[:44])
print(f"合っている字 {accuracy(guess):.0%}")


WORDS = set("""the of and to a in is it that for was
on are as with be at by this have from or one had
not but what all were when we there can an your
which their if do will each about how up out them
then many some so these would other into has more
two time could no make than first been its who now
only way may after just where most know get through
back much before good new our any same right also
because even well such here take why again""".split())


def score(text):
    """一覧にある英単語の数"""
    return sum(w.strip(".,") in WORDS
               for w in text.split())


def climb(ct, start, rng, steps=4000):
    """2 文字の入れ替えで、点数を上げていく（山登り法）"""
    key = dict(start)
    best = score(subst(ct, key))
    for _ in range(steps):
        # 平文側の 2 文字
        a, b = rng.sample(ALPHA, 2)
        inv = {v: k for k, v in key.items()}
        trial = dict(key)
        trial[inv[a]], trial[inv[b]] = b, a
        s = score(subst(ct, trial))
        if s >= best:
            key, best = trial, s
    return key, best


for seed in range(1, 5):
    rng = random.Random(seed)
    key, best = climb(SECRET, guess, rng)
    print(f"種 {seed}  点数 {best:3}  合っている字 "
          f"{accuracy(key):.0%}")


runs = [climb(SECRET, guess, random.Random(s))
        for s in range(1, 5)]
best_key = max(runs, key=lambda r: r[1])[0]
text = subst(SECRET, best_key)
for i in range(0, 132, 44):
    print(text[i:i + 44])


# ==================================================
# 第2章 ヴィジュネル暗号とエニグマ
# ==================================================

# ── 2.1 鍵の文字ごとに、ずらす数を変える ────────


def vigenere(text, key, sign=1):
    """ヴィジュネル暗号（sign=-1 で復号）"""
    out, i = [], 0
    for c in text:
        if c in ALPHA:
            k = ALPHA.index(key[i % len(key)])
            out.append(caesar(c, sign * k))
            # 英字のときだけ鍵を進める
            i += 1
        else:
            out.append(c)
    return "".join(out)


V_SECRET = vigenere(PLAIN, "cipher")
print(V_SECRET[:44])
print(vigenere(V_SECRET, "cipher", -1)[:44])


# ── 2.2 一致指数で鍵の長さを当てる ────────


def letters(text):
    """英字だけを取り出す"""
    return "".join(c for c in text if c in ALPHA)


def ic(s):
    """一致指数：2 文字選んで同じ文字になる確率"""
    n = len(s)
    count = Counter(s)
    same = sum(m * (m - 1) for m in count.values())
    return same / (n * (n - 1))


def columns(s, L):
    """L 文字おきに抜き出した L 本の列"""
    return [s[i::L] for i in range(L)]


for label, t in [("英語の平文　", PLAIN),
                 ("換字暗号　　", SECRET),
                 ("ヴィジュネル", V_SECRET)]:
    print(label, f"{ic(letters(t)):.3f}")


v = letters(V_SECRET)
for L in range(1, 11):
    avg = sum(ic(col) for col in columns(v, L)) / L
    bar = "#" * round(avg * 250)
    print(f"L={L:2}  {avg:.3f}  {bar}")


# ── 2.3 列ごとにシーザー暗号を解く ────────


def crack_vigenere(ct, L):
    """鍵の長さ L が分かっているとき、鍵を当てる"""
    key = ""
    for col in columns(letters(ct), L):
        k = min(range(26),
                key=lambda k: chi2(caesar(col, -k)))
        key += ALPHA[k]
    return key


found = crack_vigenere(V_SECRET, 6)
print("鍵:", found)
plain = vigenere(V_SECRET, found, -1)
print(plain[:44])
print(plain[44:88])


# ── 2.4 鍵を長くすると ────────


rng = random.Random(7)
long_key = "".join(make_key(rng).values())
V_LONG = vigenere(PLAIN, long_key)
v2 = letters(V_LONG)
for L in (6, 13, 26):
    avg = sum(ic(col) for col in columns(v2, L)) / L
    print(f"L={L:2}  {avg:.3f}")


# ── 2.5 機械で鍵を長くする：エニグマ ────────


# "ABC...Z"
UPPER = string.ascii_uppercase
# 配線と、切り欠きの位置
ROTORS = {
    "I":   ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
    "II":  ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
}
REFLECTOR_B = "YRUHQSLDPXNGOKMIEBFZCWVJAT"

def through(x, wiring, p, back=False):
    """回転位置 p のローターに、接点 x から電気を通す"""
    # ローター側の接点
    c = (x + p) % 26
    if back:
        return (wiring.index(UPPER[c]) - p) % 26
    return (UPPER.index(wiring[c]) - p) % 26

def press(x, rotors, pos):
    """キー x を押したとき、電気が通る接点の番号の並び"""
    path = [x]
    # 右→中→左
    for i in (2, 1, 0):
        x = through(path[-1], rotors[i], pos[i])
        path.append(x)
    y = REFLECTOR_B[path[-1]]
    path.append(UPPER.index(y))
    # 左→中→右と戻る
    for i in (0, 1, 2):
        x = through(path[-1], rotors[i], pos[i], True)
        path.append(x)
    return path


def step(pos, notch):
    """キーを押す直前に、ローターを回す"""
    left, mid, right = pos
    # 二重送り
    if mid == notch[1]:
        left, mid = left + 1, mid + 1
    elif right == notch[2]:
        mid += 1
    return [left % 26, mid % 26, (right + 1) % 26]

def enigma(text, order=("I", "II", "III"),
           start="AAA"):
    rotors = [ROTORS[r][0] for r in order]
    notch = [UPPER.index(ROTORS[r][1]) for r in order]
    pos = [UPPER.index(c) for c in start]
    out = []
    for ch in text:
        pos = step(pos, notch)
        path = press(UPPER.index(ch), rotors, pos)
        out.append(UPPER[path[-1]])
    return "".join(out)

print(enigma("AAAAA"))
CT_E = enigma("ANGRIFFUMZEHNUHR", start="QEV")
print(CT_E, enigma(CT_E, start="QEV"))


# ── 2.6 反射板の弱点とチューリングの解読 ────────


MSG = "KEINEBESONDERENEREIGNISSEWETTERBERICHTFOLGT"
CT_W = enigma(MSG, start="QEV")
crib = "WETTERBERICHT"
spots = range(len(CT_W) - len(crib) + 1)
ok = [i for i in spots
      if all(c != q for c, q in zip(CT_W[i:], crib))]
print(len(spots), "か所 → 残り", len(ok), "か所")
print("消えた位置", [i for i in spots if i not in ok])
print("本当の位置", MSG.index(crib))


# ==================================================
# 第3章 完全に安全な暗号
# ==================================================

# ── 3.1 文字ではなくビットで考える ────────


def xor(a, b):
    """バイト列 a と b を、1 バイトずつ XOR する"""
    return bytes(x ^ y for x, y in zip(a, b))


m = "HI".encode()
k = bytes([0b10101010, 0b11110000])
c = xor(m, k)
for name, v in [("平文　", m), ("鍵　　", k),
                ("暗号文", c), ("復号　", xor(c, k))]:
    bits = " ".join(f"{b:08b}" for b in v)
    print(name, bits)


# ── 3.2 ワンタイムパッド ────────


import secrets

MSG1 = b"meet me at the north gate at nine tonight"
MSG2 = b"the shipment arrives at the harbor monday"
MSG3 = b"nothing to report, everything is quiet ok"
msg = MSG1
# でたらめな鍵
otp_key = secrets.token_bytes(len(msg))
ct = xor(msg, otp_key)
print(len(msg), "バイト")
print(xor(ct, otp_key).decode())


# ── 3.3 なぜ破れないのか ────────


for g in [MSG1, MSG2, MSG3]:
    # この平文になる鍵
    fake_key = xor(ct, g)
    print(xor(ct, fake_key).decode())


# ── 3.4 鍵を 2 回使うと ────────


m1, m2 = MSG1, MSG2
# 1 本の鍵を
key = random.Random(3).randbytes(len(m1))
# 2 回使った
c1 = xor(m1, key)
c2 = xor(m2, key)

# m1 xor m2（鍵が消える）
both = xor(c1, c2)
crib = b" the "
readable = set(b"abcdefghijklmnopqrstuvwxyz ")
for i in range(len(both) - len(crib) + 1):
    frag = xor(both[i:i + len(crib)], crib)
    if all(ch in readable for ch in frag):
        print(i, frag.decode())


# ── 3.5 短い鍵から長い鍵を作る ────────


server = random.Random(2026)
tokens = [server.getrandbits(32) for _ in range(624)]
# イブには見えない
secret_key = server.getrandbits(128)


def untemper(y):
    """メルセンヌ・ツイスタの出力から、内部の値を戻す"""
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    x = y
    # 左へ 7 ずらした XOR を戻す
    for _ in range(4):
        x = y ^ ((x << 7) & 0x9D2C5680)
    y = x & 0xFFFFFFFF
    x = y
    # y ^= y >> 11 を戻す
    for _ in range(2):
        x = y ^ (x >> 11)
    return x & 0xFFFFFFFF


state = [untemper(t) for t in tokens]
clone = random.Random()
clone.setstate((3, tuple(state + [624]), None))
guess = clone.getrandbits(128)
print(f"秘密の鍵  {secret_key:032x}")
print(f"イブの予測 {guess:032x}")
print("一致:", guess == secret_key)


# ==================================================
# 第4章 ブロック暗号の作り方
# ==================================================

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
print("Δx\\Δy " + head)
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


# ==================================================
# 第5章 AES を作る
# ==================================================

# ── 5.2 バイトの掛け算：有限体 GF(2^8) ────────


def gmul(a, b):
    """GF(2^8) の掛け算（m(x) で割った余り）"""
    p = 0
    while b:
        if b & 1:
            # a を足す
            p ^= a
        # a に x を掛ける
        a <<= 1
        if a & 0x100:
            # 8 次の項 → m(x) を引く
            a ^= 0x11B
        b >>= 1
    return p


def ginv(a):
    """逆元：a^254（0 の逆元は 0 とする）"""
    r = 1
    for _ in range(254):
        r = gmul(r, a)
    return r if a else 0


print(f"57 × 83 = {gmul(0x57, 0x83):02x}")
print(f"53 の逆元 = {ginv(0x53):02x}")
print(f"53 × ca = {gmul(0x53, 0xCA):02x}")


# ── 5.3 S 箱を作る ────────


def rotl8(x, n):
    """1 バイトを左に n ビット回す"""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def make_sbox():
    box = []
    for a in range(256):
        b = ginv(a)
        s = b ^ 0x63
        for n in range(1, 5):
            s ^= rotl8(b, n)
        box.append(s)
    return box


S_AES = make_sbox()
INV_S = [S_AES.index(v) for v in range(256)]
print(f"S[00] = {S_AES[0x00]:02x}")
print(f"S[53] = {S_AES[0x53]:02x}")


best = 0
for dx in range(1, 256):
    out = Counter(S_AES[x] ^ S_AES[x ^ dx]
                  for x in range(256))
    best = max(best, max(out.values()))
print(f"差分分布表のいちばん大きな値 {best} / 256")


# ── 5.4 四つの操作 ────────


def shift_rows(s, sign=1):
    """r 行目を r 個左に回す（sign=-1 で右に戻す）"""
    return [s[r + 4 * ((c + sign * r) % 4)]
            for c in range(4) for r in range(4)]


def mix_columns(s, m=(2, 3, 1, 1)):
    """列ごとに 4 バイトを混ぜる（m を変えると逆の計算）"""
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for i in range(4):
                v ^= gmul(m[i], col[(r + i) % 4])
            out.append(v)
    return out


def add_key(s, k):
    return [a ^ b for a, b in zip(s, k)]


# ── 5.5 鍵を広げる ────────


RCON = [0x01, 0x02, 0x04, 0x08, 0x10,
        0x20, 0x40, 0x80, 0x1B, 0x36]


def expand_key(key):
    """16 バイトの鍵から、ラウンド鍵 11 個を作る"""
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            # 1 バイト回す
            t = t[1:] + t[:1]
            # S 箱
            t = [S_AES[b] for b in t]
            # 段ごとの定数
            t[0] ^= RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], [])
            for r in range(11)]


# ── 5.6 組み立てて、標準と照らし合わせる ────────


def aes_encrypt(block, key):
    """AES-128 で 16 バイトを暗号化する"""
    assert len(block) == 16 and len(key) == 16
    rk = expand_key(key)
    s = add_key(list(block), rk[0])
    for r in range(1, 11):
        s = [S_AES[b] for b in s]
        s = shift_rows(s)
        if r < 10:
            s = mix_columns(s)
        s = add_key(s, rk[r])
    return bytes(s)


# FIPS 197（2001 年の初版）付録 C.1 の例
# 00 01 02 ... 0f
key = bytes(range(16))
pt = bytes.fromhex("0011223344556677"
                   "8899aabbccddeeff")
ct = aes_encrypt(pt, key)
print("暗号文", ct.hex())
print("標準  ", "69c4e0d86a7b0430d8cdb78070b4c55a")


def aes_decrypt(block, key):
    """AES-128 で 16 バイトを復号する（暗号化の逆順）"""
    assert len(block) == 16 and len(key) == 16
    rk = expand_key(key)
    s = add_key(list(block), rk[10])
    for r in range(9, -1, -1):
        s = shift_rows(s, -1)
        s = [INV_S[b] for b in s]
        s = add_key(s, rk[r])
        if r > 0:
            s = mix_columns(s, (14, 11, 13, 9))
    return bytes(s)


print("復号  ", aes_decrypt(ct, key).hex())


r = random.Random(5)
flips = []
for _ in range(200):
    k = r.randbytes(16)
    p = bytearray(r.randbytes(16))
    a = aes_encrypt(bytes(p), k)
    p[r.randrange(16)] ^= 1 << r.randrange(8)
    b = aes_encrypt(bytes(p), k)
    flips.append(sum(bin(x ^ y).count("1")
                     for x, y in zip(a, b)))
print(f"平均 {sum(flips) / len(flips):.1f} ビット"
      f"（最少 {min(flips)}、最多 {max(flips)}）")


# ==================================================
# 第6章 暗号利用モード
# ==================================================

# ── 6.1 詰め物：パディング ────────


BLOCK = 16


def pad(data):
    """PKCS #7：足りないバイト数 n を n 個足す"""
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def unpad(data):
    """パディングを外す。形が正しくなければ ValueError"""
    if not data or len(data) % BLOCK:
        raise ValueError("長さが正しくない")
    n = data[-1]
    tail = data[-n:]
    ok = 1 <= n <= BLOCK and tail == bytes([n] * n)
    if not ok:
        raise ValueError("パディングが正しくない")
    return data[:-n]


print(pad(b"hello").hex(" "))
print(unpad(pad(b"hello")))


# ── 6.2 そのまま並べる：ECB ────────


def blocks(data):
    return [data[i:i + BLOCK]
            for i in range(0, len(data), BLOCK)]


def ecb_encrypt(data, key):
    return b"".join(aes_encrypt(b, key)
                    for b in blocks(pad(data)))


W, H = 128, 96


def padlock():
    """南京錠の絵（1 点 1 バイト、横 128 × 縦 96）"""
    img = bytearray([240] * (W * H))
    for y in range(H):
        for x in range(W):
            dx, dy = x - 64, y - 42
            dist = (dx * dx + dy * dy) ** 0.5
            ring = 18 <= dist <= 28
            if ring and y <= 46:
                # つる
                img[y * W + x] = 120
            if 32 <= x < 96 and 46 <= y < 88:
                # 本体
                img[y * W + x] = 40
            round_part = dx * dx + (y - 62) ** 2 <= 49
            slot = abs(dx) <= 3 and 62 <= y <= 78
            hole = round_part or slot
            if hole:
                # 鍵穴
                img[y * W + x] = 240
    return bytes(img)


PICTURE = padlock()
IMG_KEY = random.Random(6).randbytes(16)
ecb = ecb_encrypt(PICTURE, IMG_KEY)
plain_kinds = len(set(blocks(PICTURE)))
N_BLOCKS = len(PICTURE) // BLOCK
ecb_kinds = len(set(blocks(ecb)[:N_BLOCKS]))
print(f"ブロックの数 {N_BLOCKS}")
print(f"平文の違うブロック   {plain_kinds} 種類")
print(f"ECB の違うブロック   {ecb_kinds} 種類")


# ── 6.3 前のブロックを混ぜる：CBC ────────


def cbc_encrypt(data, key, iv):
    out, prev = [iv], iv
    for b in blocks(pad(data)):
        prev = aes_encrypt(xor(b, prev), key)
        out.append(prev)
    # IV を先頭に付ける
    return b"".join(out)


def cbc_decrypt(ct, key):
    if len(ct) < 2 * BLOCK or len(ct) % BLOCK:
        raise ValueError("暗号文の長さが正しくない")
    bs = blocks(ct)
    out = [xor(aes_decrypt(c, key), prev)
           for prev, c in zip(bs, bs[1:])]
    return unpad(b"".join(out))


iv = random.Random(7).randbytes(16)
cbc = cbc_encrypt(PICTURE, IMG_KEY, iv)
cbc_kinds = len(set(blocks(cbc)[1:N_BLOCKS + 1]))
print(f"CBC の違うブロック   {cbc_kinds} 種類")
print(cbc_decrypt(cbc, IMG_KEY) == PICTURE)


# ── 6.4 鍵の流れを作る：CTR ────────


def ctr_xor(data, key, nonce):
    """CTR モード（nonce は 8 バイト）"""
    assert len(nonce) == 8
    out = bytearray()
    for i in range(0, len(data), BLOCK):
        n = (i // BLOCK).to_bytes(8, "big")
        stream = aes_encrypt(nonce + n, key)
        out += xor(data[i:i + BLOCK], stream)
    return bytes(out)


nonce = random.Random(8).randbytes(8)
ct = ctr_xor(b"attack at dawn", IMG_KEY, nonce)
print(ct.hex(), ctr_xor(ct, IMG_KEY, nonce))


# ── 6.5 パディングオラクル攻撃 ────────


SERVER_KEY = random.Random(9).randbytes(16)
COOKIE = b"user=alice; role=admin; token=7f3a9c"
iv = random.Random(10).randbytes(16)
CAPTURED = cbc_encrypt(COOKIE, SERVER_KEY, iv)


def oracle(ct):
    """サーバー：パディングが正しいかだけを答える"""
    try:
        cbc_decrypt(ct, SERVER_KEY)
        return True
    except ValueError:
        return False


print(len(CAPTURED), "バイトの暗号文を盗聴した")
print(oracle(CAPTURED))


def recover_block(prev, c):
    """オラクルだけを使って、ブロック c の平文を取り出す"""
    # 中間値 d（後ろから）
    mid = [0] * BLOCK
    for pos in range(BLOCK - 1, -1, -1):
        # 作りたいパディング
        n = BLOCK - pos
        for g in range(256):
            f = bytearray(BLOCK)
            for j in range(pos + 1, BLOCK):
                # 後ろを n に合わせる
                f[j] = mid[j] ^ n
            f[pos] = g
            if not oracle(bytes(f) + c):
                continue
            # 偶然の 02 02 を除く
            if pos == BLOCK - 1:
                f[pos - 1] ^= 1
                if not oracle(bytes(f) + c):
                    continue
            mid[pos] = g ^ n
            break
    return xor(bytes(mid), prev)


bs = blocks(CAPTURED)
found = b"".join(recover_block(p, c)
                 for p, c in zip(bs, bs[1:]))
print(unpad(found))


# ==================================================
# 第7章 ハッシュ関数と MAC
# ==================================================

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


def expand(block):
    """64 バイトを 64 個の数に広げる（展開）"""
    w = [int.from_bytes(block[i:i + 4], "big")
         for i in range(0, 64, 4)]
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
        s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
        v = w[i - 16] + s0 + w[i - 7] + s1
        w.append(v & M32)
    return w


def compress(state, block):
    """SHA-256 の圧縮関数：64 バイトを内部状態に混ぜる"""
    w = expand(block)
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
    std = hashlib.sha256(data)
    print(mine[:32], "…", mine == std.hexdigest())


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


# サーバーだけが知る
MAC_KEY = b"k7#q-server-only"


def naive_mac(m):
    """やってはいけない MAC：H(鍵 || メッセージ)"""
    return sha256(MAC_KEY + m)


msg = b"user=alice&role=guest"
tag = naive_mac(msg)
print(msg, tag.hex()[:16], "…")


extra = b"&role=admin"
# 鍵の長さは分かる
done = len(MAC_KEY) + len(msg)
# サーバーの詰め物
glue = md_pad(done)
# イブが送るもの
forged = msg + glue + extra

state = [int.from_bytes(tag[i:i + 4], "big")
         # タグ = 内部状態
         for i in range(0, 32, 4)]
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
        # パディングを見る前に捨てる
        return False
    cbc_decrypt(ct, ENC_KEY)
    return True


# COOKIE は第6章で作った秘密のクッキー
sealed = seal(COOKIE, random.Random(13).randbytes(16))
ct, tag = sealed[:-32], sealed[-32:]
accepted = 0
# 暗号文の 1 バイトを改ざん
for g in range(256):
    tampered = bytearray(ct)
    tampered[-BLOCK - 1] = g
    if bytes(tampered) == ct:
        continue
    if etm_oracle(bytes(tampered) + tag):
        accepted += 1
print(f"受け付けられた改ざん {accepted} / 255")


# ── 7.7 認証付き暗号 AES-GCM を作って、ノンスの使い回しで破る ────────


R128 = 0xE1 << 120


def gf128_mul(x, y):
    """GF(2^128) の掛け算（GCM のビットの並べ方）"""
    z = 0
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= y
        # y に x を掛ける（右シフトが x 倍）
        y = (y >> 1) ^ R128 if y & 1 else y >> 1
    return z


def ghash(h, aad, ct):
    """AAD と暗号文を 16 バイトずつ、h の多項式に"""
    def blocks(d):
        d = d + bytes(-len(d) % 16)
        return [d[i:i + 16]
                for i in range(0, len(d), 16)]
    lens = (len(aad) * 8).to_bytes(8, "big") \
        + (len(ct) * 8).to_bytes(8, "big")
    y = 0
    for b in blocks(aad) + blocks(ct) + [lens]:
        y = gf128_mul(y ^ int.from_bytes(b, "big"), h)
    return y


def gcm_encrypt(key, iv, pt, aad=b""):
    """AES-GCM（iv は 12 バイト）。暗号文とタグを返す"""
    assert len(iv) == 12
    h = aes_encrypt(bytes(16), key)
    h = int.from_bytes(h, "big")
    j0 = iv + (1).to_bytes(4, "big")
    ct = bytearray()
    for i in range(0, len(pt), 16):
        ctr = iv + (2 + i // 16).to_bytes(4, "big")
        ct += xor(pt[i:i + 16], aes_encrypt(ctr, key))
    s = int.from_bytes(aes_encrypt(j0, key), "big")
    tag = (ghash(h, aad, ct) ^ s).to_bytes(16, "big")
    return bytes(ct), tag


# SP 800-38D の元になった GCM の仕様書の Test Case 2
ct, tag = gcm_encrypt(bytes(16), bytes(12), bytes(16))
print(ct.hex())
print(tag.hex())


def gcm_decrypt(key, iv, ct, tag, aad=b""):
    """タグが合わなければ、復号せずに None を返す"""
    assert len(iv) == 12
    # 短いタグは偽造しやすい
    if len(tag) != 16:
        return None
    h = aes_encrypt(bytes(16), key)
    h = int.from_bytes(h, "big")
    j0 = iv + (1).to_bytes(4, "big")
    s = int.from_bytes(aes_encrypt(j0, key), "big")
    good = (ghash(h, aad, ct) ^ s).to_bytes(16, "big")
    if not hmac.compare_digest(tag, good):
        return None
    pt = bytearray()
    for i in range(0, len(ct), 16):
        ctr = iv + (2 + i // 16).to_bytes(4, "big")
        pt += xor(ct[i:i + 16], aes_encrypt(ctr, key))
    return bytes(pt)


GCM_KEY = random.Random(21).randbytes(16)
iv = random.Random(22).randbytes(12)
p1 = b"pay 0100 to bob."
p2 = b"pay 0250 to amy."
# 同じ鍵で、同じ iv を 2 回使ってしまった
c1, t1 = gcm_encrypt(GCM_KEY, iv, p1)
c2, t2 = gcm_encrypt(GCM_KEY, iv, p2)
print(xor(c1, c2) == xor(p1, p2))


def gf128_pow(x, e):
    """GF(2^128) で x の e 乗（繰り返し 2 乗法）"""
    # この体の 1（ビットが逆向きなので最上位）
    r = 1 << 127
    while e:
        if e & 1:
            r = gf128_mul(r, x)
        x = gf128_mul(x, x)
        e >>= 1
    return r


def num(b):
    """16 バイトを 128 ビットの数に"""
    return int.from_bytes(b, "big")


# t1 ^ t2 = (c1 ^ c2)・h^2 から h^2 を求める
d = num(xor(c1, c2))
inv = gf128_pow(d, 2**128 - 2)
h2 = gf128_mul(num(xor(t1, t2)), inv)
# 2^128 個の元の体では、平方根は 2^127 乗
h = gf128_pow(h2, 2**127)
real = num(aes_encrypt(bytes(16), GCM_KEY))
print("認証用の鍵 h を復元:", h == real)


# 残りの仮面 s = E(j0) も、1 通目から求まる
s = num(t1) ^ ghash(h, b"", c1)
# 平文 p1 を知っていれば、好きな文に書き換えられる
fake = b"pay 9999 to eve."
c3 = xor(c1, xor(p1, fake))
t3 = (ghash(h, b"", c3) ^ s).to_bytes(16, "big")
print(gcm_decrypt(GCM_KEY, iv, c3, t3))


# ==================================================
# 第8章 剰余の世界
# ==================================================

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


# ==================================================
# 第9章 鍵交換
# ==================================================

# ── 9.1 公開の場で、秘密を作る ────────


p, g = 23, 5
# それぞれの秘密
a, b = 6, 15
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
# 2 の 2 乗：位数 q の元
G_DH = 4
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
    # ベビーステップ
    for j in range(m):
        table.setdefault(x, j)
        x = x * g % p
    # g^(-m)
    step = pow(g, -m, p)
    gamma = y
    # ジャイアントステップ
    for i in range(m):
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


# 第7章 PRIMES の小さい素数
SMALL = []
prod = 1
for q in PRIMES[1:]:
    SMALL.append(q)
    prod *= q
    if prod > 2 ** 64:
        break

rng = random.Random(19)
# p - 1 = 2 × 小さな素数の積 × k
while True:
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
    # 位数 r_ の元を作る
    while True:
        h = pow(rng.randrange(2, P_BAD - 1),
                (P_BAD - 1) // r_, P_BAD)
        if h != 1:
            break
    # ボブに h を送る
    reply = bob_reply(h)
    # 返事に合う t を探す
    for t in range(r_):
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


# ==================================================
# 第10章 RSA
# ==================================================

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


# ==================================================
# 第11章 楕円曲線暗号
# ==================================================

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


# 無限遠点
INF = None


def ec_add(P, Q, a, p):
    """楕円曲線の点の足し算"""
    if P is INF:
        return Q
    if Q is INF:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        # P + (-P)
        return INF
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
SECP_N = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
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


# k が固定
K_FIXED = rng.randrange(1, SECP_N)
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


# ==================================================
# 第12章 署名と証明書
# ==================================================

# ── 12.1 署名の乱数を、決まった手順で作る ────────


def point_bytes(P):
    """楕円曲線の点を 64 バイトにする（x と y）"""
    x, y = P
    return x.to_bytes(32, "big") + \
        y.to_bytes(32, "big")


def sign(msg, d):
    """ECDSA の署名。k を秘密鍵とメッセージから作る"""
    secret = d.to_bytes(32, "big")
    # hmac_sha256 は 7.5 節、to_int は 10.2 節
    k = to_int(hmac_sha256(secret, msg))
    # ecdsa_sign は 11.5 節、SECP_N は 11.3 節
    return ecdsa_sign(msg, d, k % (SECP_N - 1) + 1)


def keypair(rng):
    d = rng.randrange(1, SECP_N)
    return d, mul(d)   # mul: 11.3 節


# ── 12.2 証明書 ────────


def cert_body(name, pub):
    return name.encode() + b"|" + point_bytes(pub)


def make_cert(name, pub, ca_key):
    """証明書：名前と公開鍵に、認証局が署名したもの"""
    sig = sign(cert_body(name, pub), ca_key)
    return {"name": name, "pub": pub, "sig": sig}


def check_cert(cert, ca_pub):
    body = cert_body(cert["name"], cert["pub"])
    return ecdsa_verify(body, cert["sig"], ca_pub)


rng = random.Random(31)
# 認証局
CA_KEY, CA_PUB = keypair(rng)
# 銀行のサーバー
BANK_KEY, BANK_PUB = keypair(rng)
BANK = "bank.example"
BANK_CERT = make_cert(BANK, BANK_PUB, CA_KEY)
print(check_cert(BANK_CERT, CA_PUB))

fake = dict(BANK_CERT, name="evil.example")
print(check_cert(fake, CA_PUB))


# ── 12.3 握手：鍵交換に署名を付ける ────────


def server_hello(X, cert, key, rng):
    """サーバー：Y と、証明書と、やり取りへの署名を返す"""
    if X is INF or not on_curve(X):
        raise ValueError("クライアントの点が不正")
    y = rng.randrange(1, SECP_N)
    Y = mul(y)
    transcript = point_bytes(X) + point_bytes(Y)
    return y, Y, cert, sign(transcript, key)


def client_finish(x, X, Y, cert, sig, name):
    """ブラウザ：証明書と署名を確かめてから、鍵を作る"""
    if Y is INF or not on_curve(Y):
        raise ValueError("サーバーの点が不正")
    if cert["name"] != name:
        raise ValueError("証明書の名前が違う")
    if not check_cert(cert, CA_PUB):
        raise ValueError("証明書の署名が正しくない")
    transcript = point_bytes(X) + point_bytes(Y)
    if not ecdsa_verify(transcript, sig, cert["pub"]):
        raise ValueError("やり取りへの署名が正しくない")
    return sha256(point_bytes(mul(x, Y)))[:16]


x = rng.randrange(1, SECP_N)
X = mul(x)
y, Y, cert, sig = server_hello(X, BANK_CERT,
                               BANK_KEY, rng)
k_client = client_finish(x, X, Y, cert, sig, BANK)
k_server = sha256(point_bytes(mul(y, X)))[:16]
print("同じ鍵:", k_client == k_server)


# ── 12.4 イブは割り込めるか ────────


eve_e = rng.randrange(1, SECP_N)
EVE_Y = mul(eve_e)
EVE_KEY, EVE_PUB = keypair(rng)
t_eve = point_bytes(X) + point_bytes(EVE_Y)
eve_sig = sign(t_eve, EVE_KEY)
eve_cert = make_cert(BANK, EVE_PUB, EVE_KEY)

attempts = [
    # 1. Y をすり替える。署名は銀行のものをそのまま
    ("Y だけすり替え", EVE_Y, BANK_CERT, sig),
    # 2. 自分の鍵で署名し直す。証明書は銀行のもの
    ("自分で署名　　", EVE_Y, BANK_CERT, eve_sig),
    # 3. 自分の証明書を自分で作る
    ("偽の証明書　　", EVE_Y, eve_cert, eve_sig),
]
for label, Y2, cert2, sig2 in attempts:
    try:
        client_finish(x, X, Y2, cert2, sig2, BANK)
        print(label, "通ってしまった")
    except ValueError as err:
        print(label, "→ 見破った")
        print("  理由：", err)


# ==================================================
# 第13章 ショアのアルゴリズムは何を破るか
# ==================================================

# ── 13.1 素因数分解を、周期を探す問題に変える ────────


def factor_by_order(N, a):
    """a の位数から N を分解する（位数は総当たりで求める）"""
    g = math.gcd(a, N)
    if g != 1:
        # 運よく約数を引いた
        return g
    # ここが量子で速くなる
    r = order(a, N)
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
    # フーリエ変換
    for y in range(Q):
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


# ==================================================
# 第14章 格子暗号
# ==================================================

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


# ==================================================
# 第15章 ゼロ知識証明
# ==================================================

# ── 15.2 シュノアの識別 ────────


def add(P, Q):
    """secp256k1 の点の足し算"""
    return ec_add(P, Q, SECP_A, SECP_P)


def schnorr_round(x, X, rng, cheat=False):
    """シュノアの識別を 1 回行い、合否を返す"""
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
    """x を知らずに本物そっくりのやり取りを作る"""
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


# ==================================================
# 第16章 暗号の全体像
# ==================================================

# ── 16.2 「安全」の定義 ────────


def ind_cpa_game(encrypt, rounds, rng):
    """IND-CPA のゲーム：攻撃者が当てた割合を返す"""
    # 同じブロックが 2 つ
    m0 = b"A" * 32
    # 違うブロックが 2 つ
    m1 = b"A" * 16 + b"B" * 16
    wins = 0
    for _ in range(rounds):
        b = rng.getrandbits(1)
        bs = blocks(encrypt([m0, m1][b]))
        # 攻撃者：隣り合う 2 ブロックが同じなら m0
        same = any(x == y for x, y in zip(bs, bs[1:]))
        guess = 0 if same else 1
        wins += guess == b
    return wins / rounds


key = random.Random(35).randbytes(16)
rng = random.Random(36)


def enc_ecb(m):
    return ecb_encrypt(m, key)


def enc_cbc(m):
    iv = rng.randbytes(16)
    # IV 込みの暗号文
    return cbc_encrypt(m, key, iv)


for name, enc in [("ECB", enc_ecb), ("CBC", enc_cbc)]:
    rate = ind_cpa_game(enc, 200, rng)
    print(f"{name}  当たった割合 {rate:.2f}")


# ── 16.4 何を使えばよいか ────────


import ssl

ctx = ssl.create_default_context()
print("証明書が必須:",
      ctx.verify_mode == ssl.CERT_REQUIRED)
print("名前も確かめる:", ctx.check_hostname)
