"""信頼できない HTML を、入力長に比例する時間で走査するための小さな部品。

正規表現の `<tag.*?>.*?</tag>` は、閉じタグの無い細工された HTML で処理時間が
2 乗・3 乗に膨らみ、アプリを固まらせる。ここでは前から 1 回だけ読み進める。
"""

from collections.abc import Iterator
from dataclasses import dataclass
import html
import re


_TAG_NAME_RE = re.compile(r"<(/?)([a-z][a-z0-9:-]*)", re.IGNORECASE)
_TAG_DELIMITER_RE = re.compile(r"[>\"']")
_ATTRIBUTE_RE = re.compile(
    r"""([^\s/>=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*)))?"""
)
_HIDDEN_ELEMENT_RE = re.compile(r"<(script|style)\b", re.IGNORECASE)
_HIDDEN_ELEMENT_END_RES = {
    name: re.compile(rf"</{name}[^<>]*>", re.IGNORECASE) for name in ("script", "style")
}


@dataclass
class HtmlTag:
    name: str      # 小文字のタグ名
    attrs: dict[str, str]  # 小文字の属性名 -> 値(文字参照は復号済み)
    start: int
    end: int
    closing: bool


def iter_tags(source: str) -> Iterator[HtmlTag]:
    """タグを前から順に返す。属性値の引用符の中にある `>` ではタグを終わらせない。"""
    position = 0
    # これ以降に存在しないと分かった引用符は、二度と探さない(2 乗化の防止)
    exhausted: set[str] = set()
    while match := _TAG_NAME_RE.search(source, position):
        end = _tag_end(source, match.end(), exhausted)
        if end < 0:
            return
        yield HtmlTag(
            name=match.group(2).lower(),
            attrs=_parse_attributes(source[match.end():end - 1]),
            start=match.start(),
            end=end,
            closing=bool(match.group(1)),
        )
        position = end


def _parse_attributes(source: str) -> dict[str, str]:
    """属性を名前と値に分ける。

    先に境界を決めてから値を復号するので、`title="href='...'"` のように別の属性値へ
    書かれた文字列を本物の属性と取り違えない。同名の属性はブラウザと同じく最初を採用する。
    """
    attrs: dict[str, str] = {}
    for name, double, single, bare in _ATTRIBUTE_RE.findall(source):
        attrs.setdefault(name.lower(), html.unescape(double or single or bare))
    return attrs


def _tag_end(source: str, attrs_start: int, exhausted: set[str]) -> int:
    position = attrs_start
    while delimiter := _TAG_DELIMITER_RE.search(source, position):
        char = delimiter.group()
        if char == ">":
            return delimiter.end()
        position = delimiter.end()
        # 引用符が意味を持つのは属性値の先頭(= の直後)だけ
        before = delimiter.start() - 1
        while before >= attrs_start and source[before].isspace():
            before -= 1
        if before < attrs_start or source[before] != "=" or char in exhausted:
            continue
        closing = source.find(char, position)
        if closing < 0:
            exhausted.add(char)
            continue
        position = closing + 1
    return -1


def strip_tags(source: str, replacement: str = "") -> str:
    """`<...>` を取り除く。閉じていない `<` はそのまま残す。"""
    parts: list[str] = []
    position = 0
    while (start := source.find("<", position)) >= 0:
        end = source.find(">", start + 2)
        if end < 0:
            break
        parts.append(source[position:start])
        parts.append(replacement)
        position = end + 1
    parts.append(source[position:])
    return "".join(parts)


def strip_hidden_elements(source: str, replacement: str = "") -> str:
    """画面に表示されない script / style 要素を中身ごと取り除く。"""
    parts: list[str] = []
    copied = position = 0
    unclosed: set[str] = set()
    while match := _HIDDEN_ELEMENT_RE.search(source, position):
        name = match.group(1).lower()
        end = None
        if name not in unclosed:
            end = _HIDDEN_ELEMENT_END_RES[name].search(source, match.end())
        if end is None:
            unclosed.add(name)
            position = match.end()
            continue
        parts.append(source[copied:match.start()])
        parts.append(replacement)
        copied = position = end.end()
    parts.append(source[copied:])
    return "".join(parts)
