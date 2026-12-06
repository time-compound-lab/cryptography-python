# 『暗号理論入門』のコード

RSA・楕円曲線から耐量子暗号まで、Python で作って破る

Time & Compound Lab の本『暗号理論入門』（コール・デュケイド）に載っているコードの全部です。

## 手に入れ方

- 緑の「Code」ボタン →「Download ZIP」で、まとめて手に入ります。
- git を使うなら：`git clone https://github.com/time-compound-lab/cryptography-python.git`

## 動かし方

必要なもの：Python 3.9 以上（標準ライブラリだけ）。extras/ だけ cryptography（51.0）・argon2-cffi（25.1）

例：

```
python3 crypto.py
python3 run.py 5
```

## フォルダ

`crypto.py` は第1〜16章の全コードを本の順に並べたもの（本で書き足していく crypto.py の完成形）。`chapters/` は章ごとのコード（`ch05.py` は第5章、`appB.py` は付録B の演習の解答）。`run.py` は途中の章から動かすためのもので、`python3 run.py 5` は第1〜4章を表示なしで動かしてから第5章を動かします（`python3 run.py B` は演習の解答）。`extras/` は第16章の「実務ではこう書く」の例で、先に `pip install cryptography argon2-cffi` が要ります。

## 使ってよい範囲

MIT ライセンスです。自由に写し、直し、使ってください。
