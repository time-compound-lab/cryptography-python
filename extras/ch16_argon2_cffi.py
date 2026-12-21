"""第16章 暗号の全体像：実務ではこう書く（外部ライブラリの例）

先に pip install argon2-cffi が要ります。
"""
# 外部ライブラリ（pip install argon2-cffi）
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# 前の設定：19 MiB・2 回・1 列
old = PasswordHasher(
    memory_cost=19 * 1024, time_cost=2, parallelism=1)
# いまの設定：64 MiB・3 回・4 列
ph = PasswordHasher(
    memory_cost=64 * 1024, time_cost=3, parallelism=4)

users = {"alice": old.hash("correct-horse-battery")}
# いない利用者には、代わりにこれを確かめる
dummy = ph.hash("no such user")


def verified(name, password):
    try:
        ph.verify(users.get(name, dummy), password)
    except VerifyMismatchError:
        return False
    if name not in users:
        return False
    # 設定を重くした後の、初めてのログインで作り直す
    if ph.check_needs_rehash(users[name]):
        users[name] = ph.hash(password)
    return True


# 外部ライブラリ（pip install argon2-cffi）
import time

# 失敗の返事を返すまでの秒数
FAIL_TIME = 0.5


def login(name, password):
    start = time.monotonic()
    if verified(name, password):
        return True
    # 失敗なら、決めた時間まで待ってから断る
    spent = time.monotonic() - start
    time.sleep(max(0, FAIL_TIME - spent))
    return False


print(users["alice"].split("$")[3])
print(login("bob", "wrong"), login("alice", "wrong"))
print(login("alice", "correct-horse-battery"))
print(users["alice"].split("$")[3])
