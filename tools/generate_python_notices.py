"""licenses/Python-third-party-notices.txt (Python 組み込みコンポーネントの表記) を生成する。

Windows 版 Python に付属する LICENSE.txt (配布物では LICENSE-Python.txt) には、
Python 本体や拡張モジュールに組み込まれた libmpdec・HACL*・Mersenne Twister などの
著作権表示が含まれない。これらはバイナリ配布時に表示の同梱を求めるため、Python の
公式ドキュメント (Doc/license.rst) とソースのヘッダーから転記する。
Shiboken6 が取り込んでいる Python 由来のコードの表記もここに含める。

使い方:
    # 1) release.yml の Python と requirements-build.txt の PySide6 と同じバージョンを取得
    git clone --depth 1 --branch v3.12.10 https://github.com/python/cpython
    git clone --depth 1 --branch v6.11.2 https://github.com/pyside/pyside-setup
    # 2) 表記ファイルを再生成
    python tools/generate_python_notices.py 3.12.10 cpython 6.11.2 pyside-setup
"""

from pathlib import Path
import re
import sys

OUTPUT = Path(__file__).resolve().parents[1] / "licenses" / "Python-third-party-notices.txt"
RULE = "=" * 78
SECTION_TITLE = "Licenses and Acknowledgements for Incorporated Software"
SHIBOKEN_LICENSE = (
    "sources/shiboken6/shibokenmodule/files.dir/shibokensupport/signature/PSF-3.7.0.txt"
)


def incorporated_software(cpython: Path) -> str:
    """Doc/license.rst の「組み込みソフトウェア」の節を原文のまま取り出す。"""
    text = (cpython / "Doc" / "license.rst").read_text(encoding="utf-8")
    _, found, section = text.partition(f"{SECTION_TITLE}\n{'=' * len(SECTION_TITLE)}\n")
    if not found:
        raise SystemExit("Doc/license.rst に組み込みソフトウェアの節が見つかりません")
    return section.strip()


def hacl_notices(cpython: Path) -> list[str]:
    """HACL* の各ソース冒頭にあるライセンスコメントを、重複を除いて集める。"""
    notices: list[str] = []
    for path in sorted((cpython / "Modules" / "_hacl").rglob("*.[ch]")):
        match = re.match(r"\s*/\*(.*?)\*/", path.read_text(encoding="utf-8"), re.DOTALL)
        if match is None or "license" not in match.group(1).lower():
            continue
        lines = [re.sub(r"^\s*(?:\* ?)?", "", line).rstrip() for line in match.group(1).splitlines()]
        notice = "\n".join(lines).strip()
        if notice not in notices:
            notices.append(notice)
    if not any("HACL* Contributors" in notice for notice in notices):
        raise SystemExit("HACL* のライセンス表記が見つかりません")
    return notices


def format_notices(python_version: str, cpython: Path, pyside_version: str, pyside: Path) -> str:
    lines = [
        f"Python {python_version} に組み込まれたサードパーティ製コンポーネント",
        f"Third-party components incorporated in Python {python_version}",
        "",
        "AbyssPeek の Windows 版 exe に同梱している Python ランタイムには、以下の",
        "コンポーネントが組み込まれています。Python の公式ドキュメント (Doc/license.rst) と",
        "ソースコードから著作権表示とライセンス文を転記しています。",
        "exe に含まれないもの (テスト用データなど) の表記も、原文のまま残しています。",
        "Python 本体のライセンスは LICENSE-Python.txt を参照してください。",
        "",
        RULE,
        SECTION_TITLE,
        RULE,
        "",
        incorporated_software(cpython),
        "",
        RULE,
        "HACL* (hashlib: MD5 / SHA-1 / SHA-2 / SHA-3)",
        RULE,
        "Homepage: https://github.com/hacl-star/hacl-star",
    ]
    for notice in hacl_notices(cpython):
        lines += ["", notice]
    lines += [
        "",
        RULE,
        f"Python code used in Shiboken6 {pyside_version} (Qt for Python)",
        RULE,
        "Copyright 2001-2018, Python Software Foundation.",
        "",
        (pyside / SHIBOKEN_LICENSE).read_text(encoding="utf-8").strip(),
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    python_version, cpython, pyside_version, pyside = sys.argv[1:]
    text = format_notices(python_version, Path(cpython), pyside_version, Path(pyside))
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
