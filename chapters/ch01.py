"""第1章 暗号とは何か

実行：python3 chapters/ch01.py
"""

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
print(secret[:44])
ranked = sorted((chi2(caesar(secret, -k)), k)
                for k in range(26))
for val, k in ranked[:3]:
    head = caesar(secret, -k)[:24]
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
