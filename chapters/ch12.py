"""第12章 署名と証明書

このファイルだけでは動きません。前の章の関数を使うので、
python3 run.py 12 で動かします（第1〜11章を先に動かします）。
"""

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
