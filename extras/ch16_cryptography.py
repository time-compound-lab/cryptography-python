"""第16章 暗号の全体像：実務ではこう書く（外部ライブラリの例）

先に pip install cryptography が要ります。
"""
# 外部ライブラリ（pip install cryptography）
import secrets
from cryptography.hazmat.primitives.ciphers import (
    aead,
)
from cryptography.exceptions import InvalidTag

key = aead.AESGCM.generate_key(bit_length=256)
gcm = aead.AESGCM(key)
# 毎回新しい 96 bit のノンス
nonce = secrets.token_bytes(12)
# 鍵の ID と形式の版。暗号化しないが、AAD で守る
aad = b"key-id:2026-12|v1"
# 頭から、ID と版・ノンス・暗号文の順に保存する
ct = gcm.encrypt(nonce, b"secret", aad)
blob = aad + nonce + ct
head, body = blob[:len(aad)], blob[len(aad):]
try:
    pt = gcm.decrypt(body[:12], body[12:], head)
except InvalidTag:
    # 改ざん・鍵違い。理由は相手に返さない
    pt = None


# 外部ライブラリ（pip install cryptography）
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf import hkdf

derived = hkdf.HKDF(
    algorithm=hashes.SHA256(), length=32,
    # salt は相手と同じ値を使う（公開してよい）。
    # None（全部 0）も可。ECDH の出力も
    # Extract を通せば一様な鍵になる
    salt=None, info=b"app-enc-v1",
).derive(b"shared-secret-material")


# 外部ライブラリ（pip install cryptography）
from cryptography.hazmat.primitives.asymmetric \
    import ed25519

sk = ed25519.Ed25519PrivateKey.generate()
sig = sk.sign(b"pay bob 100 yen")
sk.public_key().verify(sig, b"pay bob 100 yen")
