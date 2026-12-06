"""第2章 ヴィジュネル暗号とエニグマ

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 2 で動かします（第1〜1章を先に動かします）。
"""

# ── 2.1 鍵の文字ごとに、ずらす数を変える ────────


def vigenere(text, key, sign=1):
    """ヴィジュネル暗号（sign=-1 で復号）"""
    out, i = [], 0
    for c in text:
        if c in ALPHA:
            k = ALPHA.index(key[i % len(key)])
            out.append(caesar(c, sign * k))
            i += 1          # 英字のときだけ鍵を進める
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


UPPER = string.ascii_uppercase      # "ABC...Z"
ROTORS = {          # 配線と、切り欠きの位置
    "I":   ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
    "II":  ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
}
REFLECTOR_B = "YRUHQSLDPXNGOKMIEBFZCWVJAT"

def through(x, wiring, p, back=False):
    """回転位置 p のローターに、接点 x から電気を通す"""
    c = (x + p) % 26        # ローター側の接点
    if back:
        return (wiring.index(UPPER[c]) - p) % 26
    return (UPPER.index(wiring[c]) - p) % 26

def press(x, rotors, pos):
    """キー x を押したとき、電気が通る接点の番号の並び"""
    path = [x]
    for i in (2, 1, 0):                 # 右→中→左
        x = through(path[-1], rotors[i], pos[i])
        path.append(x)
    path.append(UPPER.index(REFLECTOR_B[path[-1]]))
    for i in (0, 1, 2):                 # 左→中→右と戻る
        x = through(path[-1], rotors[i], pos[i], True)
        path.append(x)
    return path


def step(pos, notch):
    """キーを押す直前に、ローターを回す"""
    left, mid, right = pos
    if mid == notch[1]:                 # 二重送り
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
