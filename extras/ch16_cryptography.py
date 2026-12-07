"""第16章 暗号の全体像：実務ではこう書く（外部ライブラリの例）

先に pip install cryptography が要ります。
"""
# 外部ライブラリ（pip install cryptography）
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric \
    import ed25519
from cryptography.hazmat.primitives.ciphers import (
    aead,
)
from cryptography.hazmat.primitives.kdf import hkdf
from cryptography.exceptions import InvalidTag

# 1. 認証付き暗号（AES-256-GCM + AAD）
key = aead.AESGCM.generate_key(bit_length=256)
gcm = aead.AESGCM(key)
# 毎回新しい 96 bit のノンス
nonce = secrets.token_bytes(12)
# 暗号化しないが守る文脈（鍵の ID と形式の版）
aad = b"key-id:2026-12|v1"
# ノンスを暗号文の頭に付けて保存する
blob = nonce + gcm.encrypt(nonce, b"secret", aad)
try:
    pt = gcm.decrypt(blob[:12], blob[12:], aad)
except InvalidTag:
    # 改ざん・鍵違い。理由は相手に返さない
    pt = None

# 2. 共有秘密からの鍵導出（HKDF-SHA256）
derived = hkdf.HKDF(
    algorithm=hashes.SHA256(), length=32,
    # salt は相手と同じ値を使う（公開してよい）。
    # None（全部 0）も可。ECDH の出力も
    # Extract を通せば一様な鍵になる
    salt=None, info=b"app-enc-v1",
).derive(b"shared-secret-material")

# 3. 決定論的署名（Ed25519）
sk = ed25519.Ed25519PrivateKey.generate()
sig = sk.sign(b"pay bob 100 yen")
sk.public_key().verify(sig, b"pay bob 100 yen")
