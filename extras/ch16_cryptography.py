"""第16章 暗号の全体像：実務ではこう書く（外部ライブラリの例）

先に pip install cryptography が要ります。
"""
# 外部ライブラリ（pip install cryptography）
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
)
from cryptography.hazmat.primitives.ciphers import (
    aead,
)
from cryptography.hazmat.primitives.kdf import hkdf

# 1. 認証付き暗号（AES-256-GCM + AAD）
key = aead.AESGCM.generate_key(bit_length=256)
nonce = secrets.token_bytes(12)  # 毎回新しい 96 bit
aad = b"header:v1"               # 改ざんのみ検出する文脈
ct = aead.AESGCM(key).encrypt(nonce, b"secret", aad)
pt = aead.AESGCM(key).decrypt(nonce, ct, aad)

# 2. 共有秘密からの鍵導出（HKDF-SHA256）
derived = hkdf.HKDF(
    algorithm=hashes.SHA256(), length=32,
    salt=secrets.token_bytes(16), info=b"app-enc-v1",
).derive(b"shared-secret-material")

# 3. 決定論的署名（Ed25519）
sk = ed25519.Ed25519PrivateKey.generate()
sig = sk.sign(b"pay bob 100 yen")
sk.public_key().verify(sig, b"pay bob 100 yen")
