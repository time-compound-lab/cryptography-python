"""第16章 暗号の全体像：実務ではこう書く（外部ライブラリの例）

先に pip install argon2-cffi が要ります。
"""
# 外部ライブラリ（pip install argon2-cffi）
from argon2 import PasswordHasher

ph = PasswordHasher()            # Argon2id（既定）
stored = ph.hash("correct-horse-battery-staple")
ph.verify(stored, "correct-horse-battery-staple")
