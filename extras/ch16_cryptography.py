"""第16章 暗号の全体像：実務ではこう書く（外部ライブラリの例）

先に pip install cryptography が要ります。
"""
# 外部ライブラリ（pip install cryptography）
import secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers \
    import aead

# 鍵の ID → 鍵。本物は KMS などから受け取る
KEYS = {}
KEYS[b"k1"] = aead.AESGCM.generate_key(bit_length=256)
now = b"k1"


def seal(data):
    """いまの鍵で暗号化する。頭は形式の版と鍵の ID"""
    head = b"v1|" + now + b"|"
    # 毎回新しい 96 ビットのノンス
    nonce = secrets.token_bytes(12)
    gcm = aead.AESGCM(KEYS[now])
    ct = gcm.encrypt(nonce, data, head)
    return head + nonce + ct


# 外部ライブラリ（pip install cryptography）
def unseal(blob):
    """頭の ID で鍵を選んで復号する。古い鍵かも返す"""
    try:
        ver, kid, body = blob.split(b"|", 2)
        if ver != b"v1":
            raise ValueError
        head = ver + b"|" + kid + b"|"
        gcm = aead.AESGCM(KEYS[kid])
        data = gcm.decrypt(body[:12], body[12:], head)
    except (ValueError, KeyError, InvalidTag):
        # 改ざん・鍵違い。理由は相手に返さない
        raise ValueError("復号できない") from None
    return data, kid != now


# 外部ライブラリ（pip install cryptography）
rows = [seal(b"card 1111"), seal(b"card 2222")]

# 1. 新しい鍵を足し、暗号化に使う鍵を切り替える
KEYS[b"k2"] = aead.AESGCM.generate_key(bit_length=256)
now = b"k2"

# 2. 古い鍵の暗号文を読み、新しい鍵で書き直す
for i, blob in enumerate(rows):
    data, stale = unseal(blob)
    if stale:
        rows[i] = seal(data)

# 3. 残りが無いのを確かめてから、古い鍵を捨てる
if not any(unseal(blob)[1] for blob in rows):
    del KEYS[b"k1"]
print([unseal(blob)[0] for blob in rows])

# 同じ鍵に別の ID を付けて、頭だけの書き換えを試す
KEYS[b"k9"] = KEYS[b"k2"]
# 最後の 1 ビットを変えたものと、ID を書き換えたもの
for bad in [rows[0][:-1] + bytes([rows[0][-1] ^ 1]),
            rows[0].replace(b"k2", b"k9", 1)]:
    try:
        unseal(bad)
    except ValueError as err:
        print(err)


# 外部ライブラリ（pip install cryptography）
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf import hkdf


def derive(secret, info):
    """共有秘密から、用途名 info の 256 ビットの鍵を導く"""
    # salt は相手と同じ値を使う（公開してよい）。
    # None（全部 0）も可
    return hkdf.HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=None, info=info).derive(secret)


enc_key = derive(b"shared-secret-material", b"enc v1")
mac_key = derive(b"shared-secret-material", b"mac v1")
print("用途ごとに別の鍵:", enc_key != mac_key)


# 外部ライブラリ（pip install cryptography）
from cryptography.hazmat.primitives.asymmetric \
    import mlkem, x25519

# アリス：使い捨ての鍵を 2 種類作り、公開鍵を送る
a_kem = mlkem.MLKEM768PrivateKey.generate()
a_dh = x25519.X25519PrivateKey.generate()
pub_kem = a_kem.public_key().public_bytes_raw()
pub_dh = a_dh.public_key().public_bytes_raw()
hello = pub_kem + pub_dh

# ボブ：ML-KEM で秘密を包み、自分の X25519 の
# 公開鍵を添えて返す
KemPub = mlkem.MLKEM768PublicKey
DhPub = x25519.X25519PublicKey
to_alice = KemPub.from_public_bytes(hello[:1184])
s_kem, wrapped = to_alice.encapsulate()
b_dh = x25519.X25519PrivateKey.generate()
s_dh = b_dh.exchange(
    DhPub.from_public_bytes(hello[1184:]))
pub_b = b_dh.public_key().public_bytes_raw()
reply = wrapped + pub_b
# やり取りの全部も混ぜて、すり替えたら鍵が変わるように
info = b"my-app hybrid v1" + hello + reply
key_b = derive(s_kem + s_dh, info)


# 外部ライブラリ（pip install cryptography）
s_kem = a_kem.decapsulate(reply[:1088])
s_dh = a_dh.exchange(
    DhPub.from_public_bytes(reply[1088:]))
info = b"my-app hybrid v1" + hello + reply
key_a = derive(s_kem + s_dh, info)

print(f"送った {len(hello)} バイト、"
      f"返った {len(reply)} バイト")
print("同じ鍵:", key_a == key_b)


# 外部ライブラリ（pip install cryptography）
from cryptography.hazmat.primitives import hpke

suite = hpke.Suite(
    hpke.KEM.MLKEM768_X25519,
    hpke.KDF.HKDF_SHA256,
    hpke.AEAD.AES_256_GCM)
# 受け取る側の鍵（公開鍵を前もって配っておく）
sk = hpke.MLKEM768X25519PrivateKey(
    mlkem.MLKEM768PrivateKey.generate(),
    x25519.X25519PrivateKey.generate())
info = b"my-app order v1"
box = suite.encrypt(b"pay bob 100 yen",
                    sk.public_key(), info=info)
print(suite.decrypt(box, sk, info=info))


# 外部ライブラリ（pip install cryptography）
from cryptography.hazmat.primitives.asymmetric \
    import ed25519

sign_key = ed25519.Ed25519PrivateKey.generate()
order = b"pay bob 100 yen"
sig = sign_key.sign(order)
sign_key.public_key().verify(sig, order)


# 外部ライブラリ（pip install cryptography）
import datetime
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric \
    import ec

TODAY = datetime.datetime(2026, 12, 21)
DAY = datetime.timedelta(days=1)
Usage = x509.ExtendedKeyUsageOID


def extensions(name, pub, up_pub, is_ca):
    """証明書に書く「使ってよい用途」など"""
    use = [False] * 9
    # 5：証明書に署名する、0：通信で署名する
    use[5 if is_ca else 0] = True
    yield x509.BasicConstraints(is_ca, None), True
    yield x509.KeyUsage(*use), True
    mine = x509.SubjectKeyIdentifier
    yield mine.from_public_key(pub), False
    upper = x509.AuthorityKeyIdentifier
    yield upper.from_issuer_public_key(up_pub), False
    if not is_ca:
        yield x509.SubjectAlternativeName(
            [x509.DNSName(name)]), False
        yield x509.ExtendedKeyUsage(
            [Usage.SERVER_AUTH]), False


# 外部ライブラリ（pip install cryptography）
def issue(name, days, ca=None, is_ca=False):
    """証明書を出す。ca が無ければ自分で署名（ルート）"""
    key = ec.generate_private_key(ec.SECP256R1())
    me = x509.Name([x509.NameAttribute(
        x509.NameOID.COMMON_NAME, name)])
    up_cert, up_key = ca or (None, key)
    b = x509.CertificateBuilder(
        up_cert.subject if ca else me, me,
        key.public_key(), x509.random_serial_number(),
        TODAY - DAY, TODAY + days * DAY)
    for ext, critical in extensions(
            name, key.public_key(),
            up_key.public_key(), is_ca):
        b = b.add_extension(ext, critical)
    return b.sign(up_key, hashes.SHA256()), key


# 外部ライブラリ（pip install cryptography）
from cryptography.x509 import verification

root = issue("Root CA", 3650, is_ca=True)
middle = issue("Middle CA", 1000, root, is_ca=True)
leaf, _ = issue("bank.example", 90, middle)
store = verification.Store([root[0]])


def check(label, name, chain, when):
    host = x509.DNSName(name)
    policy = verification.PolicyBuilder()
    policy = policy.store(store).time(when)
    v = policy.build_server_verifier(host)
    try:
        v.verify(leaf, chain)
        print(label, "→ 通った")
    except verification.VerificationError:
        print(label, "→ 断った")


mid = [middle[0]]
check("正しい鎖　　　　", "bank.example", mid, TODAY)
check("名前が違う　　　", "evil.example", mid, TODAY)
check("期限が切れた　　", "bank.example", mid,
      TODAY + 100 * DAY)
check("中間証明書を忘れ", "bank.example", [], TODAY)
