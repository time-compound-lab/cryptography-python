"""第16章 暗号の全体像

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 16 で動かします（第1〜15章を先に動かします）。
"""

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
