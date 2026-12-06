"""途中の章から動かす。

    python3 run.py 5     第1〜4章を表示なしで動かしてから、第5章を動かす
    python3 run.py B     第1〜16章を表示なしで動かしてから、付録B（演習の解答）を動かす

本では、すべてのコードを 1 つのファイル crypto.py に、本の順に書き足していきます。
後の章は、前の章で作った関数と変数をそのまま使います。そこで、前の章のファイルを
同じ場所（名前空間）で先に動かしてから、選んだ章を動かします。
"""
import contextlib
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent / "chapters"
LAST = 16


def run(path, ns):
    code = compile(path.read_text(encoding="utf-8"), str(path), "exec")
    exec(code, ns)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return
    arg = sys.argv[1].upper()
    target = LAST + 1 if arg == "B" else int(arg)
    ns = {"__name__": "__main__"}
    with contextlib.redirect_stdout(io.StringIO()):
        for n in range(1, min(target, LAST + 1)):
            run(HERE / f"ch{n:02d}.py", ns)
    run(HERE / ("appB.py" if arg == "B" else f"ch{target:02d}.py"), ns)


if __name__ == "__main__":
    main()
