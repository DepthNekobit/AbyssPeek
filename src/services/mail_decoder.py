from collections.abc import Iterator
from dataclasses import dataclass, field
from email.header import decode_header
from email.message import Message
from email.parser import BytesParser, Parser
from email.policy import EmailPolicy
import html
import re

from src.utils.html_scan import strip_hidden_elements, strip_tags


CHARSET_FALLBACKS = ("utf-8", "iso-2022-jp", "cp932", "latin-1")
_HEADER_LINE_RE = re.compile(r"[A-Za-z0-9-]+[ \t]*:(?!//)|From ")


class _TolerantPolicy(EmailPolicy):
    """壊れたヘッダーがあっても、その 1 行を生の文字列として扱い解析を続ける。

    標準ライブラリのヘッダー解析は `Reply-To: a, :` のような値で IndexError などを
    送出する。送信者がこれを使って解析全体を失敗させられないようにする。
    """

    def header_fetch_parse(self, name, value):
        try:
            return super().header_fetch_parse(name, value)
        except Exception:  # 標準ライブラリ内部の例外は種類が定まらない
            return " ".join(str(value).split())


_MAIL_POLICY = _TolerantPolicy()


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size: int | None = None
    is_body: bool = False  # ファイル名付きだが、本文として表示・解析したパート


@dataclass
class DecodedMail:
    headers: list[tuple[str, str]]
    body_text: str
    body_html: str
    body_content_type: str
    attachments: list[AttachmentInfo] = field(default_factory=list)

    def first_header(self, name: str) -> str | None:
        target = name.lower()
        for header_name, value in self.headers:
            if header_name.lower() == target:
                return value
        return None

    def all_headers(self, name: str) -> list[str]:
        target = name.lower()
        return [value for header_name, value in self.headers if header_name.lower() == target]


def decode_mail(raw_message: bytes) -> DecodedMail:
    message = BytesParser(policy=_MAIL_POLICY).parsebytes(raw_message)
    return _build_decoded_mail(message, prefer_text_payload=False)


def decode_mail_text(raw_text: str) -> DecodedMail:
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n").removeprefix("\ufeff")
    normalized = _decode_raw_iso2022jp(_strip_leading_blank_lines(normalized))
    message = Parser(policy=_MAIL_POLICY).parsestr(normalized)
    return _build_decoded_mail(message, prefer_text_payload=True)


def _strip_leading_blank_lines(text: str) -> str:
    """コピー時に混ざった先頭の空行を除く(残すとヘッダー全体が本文扱いになる)。"""
    stripped = re.sub(r"\A(?:[ \t]*\n)+", "", text)
    return stripped if _HEADER_LINE_RE.match(stripped) else text


def _decode_raw_iso2022jp(text: str) -> str:
    """7bit のまま貼り付けられた ISO-2022-JP のエスケープシーケンスを行単位で復号する。"""
    if "\x1b" not in text:
        return text
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if "\x1b" not in line:
            continue
        try:
            lines[index] = line.encode("ascii").decode("iso-2022-jp")
        except UnicodeError:
            continue
    return "\n".join(lines)


def _build_decoded_mail(message: Message, prefer_text_payload: bool) -> DecodedMail:
    headers = [(name, _decode_value(str(value))) for name, value in message.items()]
    plain_part, html_part = _select_body_parts(message)
    body_text, body_html, body_content_type = _extract_body(
        plain_part, html_part, prefer_text_payload=prefer_text_payload
    )
    return DecodedMail(
        headers=headers,
        body_text=body_text,
        body_html=body_html,
        body_content_type=body_content_type,
        attachments=_extract_attachments(message, body_parts=(plain_part, html_part)),
    )


def _decode_value(value: str) -> str:
    decoded_chunks: list[str] = []
    try:
        chunks = decode_header(value)
    except Exception:
        return value.strip()

    for chunk, charset in chunks:
        if isinstance(chunk, bytes):
            decoded_chunks.append(_decode_bytes(chunk, charset))
        else:
            decoded_chunks.append(chunk)
    return "".join(decoded_chunks).strip()


def _extract_body(
    plain_part: Message | None, html_part: Message | None, prefer_text_payload: bool = False
) -> tuple[str, str, str]:
    html_text = (
        _decode_part_text(html_part, prefer_text_payload=prefer_text_payload)
        if html_part is not None
        else ""
    )

    if plain_part is not None:
        return (
            _decode_part_text(plain_part, prefer_text_payload=prefer_text_payload),
            html_text,
            "text/plain",
        )

    if html_part is not None:
        return _html_to_text(html_text), html_text, "text/html"

    return "", "", ""


def _select_body_parts(message: Message) -> tuple[Message | None, Message | None]:
    """本文として扱う (text/plain, text/html) のパートを選ぶ。

    ファイル名の無いパートを優先し、1 つも無いときだけファイル名付きのパートを使う。
    `Content-Type: text/html; name=...` を付けるだけで本文の検査を逃れられるのを防ぐ。
    """
    named: list[Message] = []
    unnamed: list[Message] = []
    for part in _iter_inline_leaf_parts(message):
        if part.get_content_type() in ("text/plain", "text/html"):
            (named if part.get_filename() else unnamed).append(part)
    candidates = unnamed or named

    def first(content_type: str) -> Message | None:
        return next((p for p in candidates if p.get_content_type() == content_type), None)

    return first("text/plain"), first("text/html")


def _iter_inline_leaf_parts(message: Message, is_root: bool = True) -> Iterator[Message]:
    """添付コンテナ配下へ降りず、外側メールの本文候補だけを列挙する。"""
    is_container = message.get_content_maintype() == "multipart"
    # 最上位の multipart はメール本体なので、添付扱いの指定があっても中を見る
    if message.get_content_disposition() == "attachment" and not (is_root and is_container):
        return
    if not message.is_multipart():
        yield message
        return
    # 転送メール (message/rfc822) などの添付は外側の本文ではない
    if not is_container and message.get_filename():
        return

    payload = message.get_payload()
    if not isinstance(payload, list):
        return
    for part in payload:
        yield from _iter_inline_leaf_parts(part, is_root=False)


def _extract_attachments(
    message: Message, body_parts: tuple[Message | None, ...] = ()
) -> list[AttachmentInfo]:
    attachments: list[AttachmentInfo] = []
    for part in message.walk():
        if part.get_content_maintype() == "multipart":
            continue
        filename = part.get_filename()
        if part.get_content_disposition() != "attachment" and not filename:
            continue
        payload = part.get_payload(decode=True)
        attachments.append(
            AttachmentInfo(
                filename=_decode_value(filename) if filename else "(名称不明)",
                content_type=part.get_content_type(),
                size=len(payload) if payload is not None else None,
                is_body=any(part is body for body in body_parts),
            )
        )
    return attachments


def _decode_part_text(part: Message, prefer_text_payload: bool = False) -> str:
    raw_payload = part.get_payload()
    transfer_encoding = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    if (
        prefer_text_payload
        and isinstance(raw_payload, str)
        and transfer_encoding not in ("base64", "quoted-printable")
    ):
        return _normalize_newline(raw_payload).strip()

    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None

    if payload is None:
        if isinstance(raw_payload, str):
            return _normalize_newline(raw_payload).strip()
        return ""

    charset = part.get_content_charset()
    text = _decode_bytes(payload, charset)
    return _normalize_newline(text).strip()


def _decode_bytes(data: bytes, charset: str | None) -> str:
    encodings = [charset] if charset else []
    encodings.extend(CHARSET_FALLBACKS)

    for encoding in encodings:
        if not encoding:
            continue
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue

    return data.decode("utf-8", errors="replace")


def _normalize_newline(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _html_to_text(html_body: str) -> str:
    without_script = strip_hidden_elements(html_body)
    with_breaks = re.sub(r"(?i)<br\s*/?>", "\n", without_script)
    with_blocks = re.sub(r"(?i)</(p|div|li|tr|h1|h2|h3|h4|h5|h6)>", "\n", with_breaks)
    without_tags = strip_tags(with_blocks)
    decoded = html.unescape(without_tags)
    cleaned_lines = [line.strip() for line in _normalize_newline(decoded).split("\n")]
    return "\n".join(line for line in cleaned_lines if line)
