"""메일 한 통(.eml)에서 헤더·경로·첨부를 꺼내 위조 신호를 정리하는 도구.

신고 메일 한 통이 손에 들어왔을 때, 사람이 눈으로 헤더를 읽는 대신 같은 순서로
훑어 볼 수 있게 만든 도구다. 보낸 사람·회신 주소·반송 주소의 도메인이 서로
맞는지, 수신 서버가 남긴 SPF/DKIM/DMARC 판정이 무엇인지, `Received` 홉이 어떤
IP와 서버를 거쳐 왔는지, 본문이 어디로 보내려 하는지, 첨부가 무엇인지를
한 번에 남긴다.

사용 예::

    python3 -m forenzer_dfir.email_forensics examples/sample_email/ \\
        --format markdown --output email-report.md

    python3 -m forenzer_dfir.email_forensics phishing.eml --json --defang
    python3 -m forenzer_dfir.email_forensics inbox/ --fail-on medium

여기서 나오는 것은 "이 메일은 악성"이라는 판정이 아니라, 사람이 먼저 볼
자리(불일치·인증 실패·위험 확장자)다. 정상 메일도 마케팅 발송 대행사를 거치면
Return-Path가 달라지고, 사내 보안 게이트웨이가 헤더를 덧붙인다.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from email import header as email_header
from email.message import Message
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .common import ensure_parent, human_bytes, iso_utc
from .ioc_scanner import IPV4_RE, URL_RE, clean_url, defang

SCHEMA = "forenzer.email_forensics/1"
SEVERITIES = ("high", "medium", "low")
BODY_PREVIEW_CHARS = 1000

# 위험 확장자: 실행·스크립트·매크로·이미지/압축 컨테이너. 업무용 문서라도
# 매크로가 도는 형식(xlsm/docm/pptm)은 따로 표시한다.
RISK_EXTENSIONS = {
    ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".lnk", ".jar", ".apk",
    ".iso", ".img", ".vhd", ".vhdx", ".zip", ".rar", ".7z", ".ace", ".cab",
    ".xlsm", ".docm", ".pptm", ".xlam",
}

# 이중 확장자를 만들 때 앞에 붙이기 좋은 '무해해 보이는' 확장자.
DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
    ".csv", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".html", ".htm",
    ".xml", ".json",
}

# 표시 이름에 들어 있으면 사칭을 의심하는 서비스 이름. From 도메인에 같은
# 단어가 있으면 정상으로 본다(예: name="Microsoft", domain="microsoft.com").
BRAND_KEYWORDS = (
    "microsoft", "office365", "office 365", "outlook", "onedrive", "sharepoint",
    "google", "gmail", "apple", "icloud", "paypal", "amazon", "netflix",
    "dhl", "fedex", "toss", "coupang", "github",
)

AUTH_METHODS = ("spf", "dkim", "dmarc")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([A-Za-z]+)", re.IGNORECASE)
EMAIL_IN_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
DOMAIN_IN_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9@._-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])"
)
IPV6_BRACKET_RE = re.compile(r"\[IPv6:([0-9A-Fa-f:.]+)\]", re.IGNORECASE)
BIDI_CONTROLS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                 "\u2066", "\u2067", "\u2068", "\u2069"}

# 확장자별로 기대하는 Content-Type. 여기 없는 확장자는 형식 불일치를 보지 않는다.
EXT_CONTENT_TYPES = {
    ".pdf": {"application/pdf"},
    ".txt": {"text/plain"},
    ".csv": {"text/csv", "application/csv", "text/plain"},
    ".html": {"text/html"},
    ".htm": {"text/html"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".png": {"image/png"},
    ".gif": {"image/gif"},
    ".zip": {"application/zip", "application/x-zip-compressed", "multipart/x-zip"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    ".xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    ".pptx": {"application/vnd.openxmlformats-officedocument.presentationml.presentation"},
    ".doc": {"application/msword"},
    ".xls": {"application/vnd.ms-excel"},
    ".ppt": {"application/vnd.ms-powerpoint"},
    ".exe": set(),  # 실행 파일은 Content-Type이 제각각이라 보지 않는다
}

# 파일 앞부분(매직 바이트)과 그 형식에서 허용되는 확장자.
MAGIC_CHECKS = (
    (b"MZ", "실행 파일(PE)", {".exe", ".dll", ".scr", ".com", ".cpl", ".sys", ".ocx"}),
    (b"%PDF", "PDF", {".pdf"}),
    (b"PK\x03\x04", "ZIP 컨테이너", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk",
                                    ".odt", ".ods", ".odp", ".epub", ".xlsm", ".docm", ".pptm"}),
    (b"\xd0\xcf\x11\xe0", "구형 Office(OLE)", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
    (b"\x7fELF", "실행 파일(ELF)", set()),
    (b"Rar!", "RAR 압축", {".rar"}),
)


# --------------------------------------------------------------------------
# 헤더·주소 해석
# --------------------------------------------------------------------------


def repair_surrogates(text: str) -> str:
    """compat32가 8비트 헤더를 surrogateescape로 읽은 경우 UTF-8로 되돌린다.

    인코딩 워드(RFC 2047)를 쓰지 않고 날것의 UTF-8을 헤더에 넣은 메일이
    흔한데, 그대로 두면 표시 이름·파일명이 깨져 RLO 같은 특수 문자도
    놓친다.
    """
    if not any("\ud800" <= char <= "\udcff" for char in text):
        return text
    try:
        return text.encode("ascii", "surrogateescape").decode("utf-8", "replace")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


def decode_header_value(value) -> str:
    """RFC 2047로 인코딩된 헤더 값을 사람이 읽을 수 있게 푼다.

    8비트 그대로 온 헤더는 compat32가 `email.header.Header` 객체로 감싸고
    `str()`에서는 `unknown-8bit`로 읽혀 글자가 깨진다. 한 번 RFC 2047 형태로
    다시 인코딩한 뒤 풀면 원래 바이트를 UTF-8로 해석할 수 있다.
    """
    if value is None:
        return ""
    if isinstance(value, email_header.Header):
        try:
            value = value.encode()
        except Exception:  # 깨진 헤더는 원문 그대로 둔다
            return repair_surrogates(str(value).strip())
    if not value:
        return ""
    try:
        chunks = email_header.decode_header(value)
    except Exception:  # 깨진 헤더는 원문 그대로 둔다
        return repair_surrogates(str(value).strip())
    parts = []
    for chunk, charset in chunks:
        if isinstance(chunk, bytes):
            try:
                parts.append(chunk.decode(charset or "utf-8", errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return repair_surrogates("".join(parts).strip())


def parse_datetime_header(value):
    if not value:
        return None
    try:
        moment = parsedate_to_datetime(str(value))
    except (TypeError, ValueError, IndexError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment


def address_domain(address: str) -> str:
    address = (address or "").strip().strip("<>").lower()
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].strip(".")


def registrable_domain(domain: str) -> str:
    """비교용 기본 도메인. ``mail.example.co.kr`` → ``example.co.kr``.

    서브도메인만 다른 경우(``it.example.com`` vs ``example.com``)를 불일치로
    보지 않기 위한 것이다. 공개 접미사 목록을 쓰지 않고 흔한 2단계 접미사만
    처리하므로, 과하게 합쳐지면 불일치를 놓칠 수 있다(그쪽이 오탐보다 낫다).
    """
    labels = [label for label in (domain or "").lower().strip(".").split(".") if label]
    if len(labels) < 2:
        return ".".join(labels)
    if len(labels) >= 3 and labels[-2] in {
        "co", "or", "ne", "go", "ac", "re", "pe", "kr", "com", "net", "org"
    } and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def split_address_text(text: str) -> list[tuple[str, str]]:
    """주소 헤더 한 줄을 (이름, 주소) 목록으로 직접 나눈다.

    `email.utils.getaddresses`는 최근 버전에서 형식이 엄격해져, 표시 이름에
    `@`나 `https://`가 들어간 사칭성 헤더(`help@evil.example <a@example.com>`)를
    통째로 버리거나 `https:`를 그룹 이름으로 오해한다. 포렌식에서는 그런
    비정상 헤더야말로 봐야 할 대상이므로, 따옴표와 꺾쇠를 직접 세어 나눈다.
    """
    chunks, buffer, depth, quoted = [], [], 0, False
    for char in text:
        if char == '"':
            quoted = not quoted
        elif not quoted:
            if char == "<":
                depth += 1
            elif char == ">" and depth:
                depth -= 1
            elif char == "," and depth == 0:
                chunks.append("".join(buffer))
                buffer = []
                continue
        buffer.append(char)
    chunks.append("".join(buffer))

    pairs = []
    for chunk in chunks:
        chunk = chunk.strip().strip(";").strip()
        if not chunk:
            continue
        match = re.match(r"^(?P<name>.*?)\s*<(?P<addr>[^<>]+)>\s*$", chunk, re.S)
        if match:
            name = match.group("name").strip().strip('"').strip()
            pairs.append((name, match.group("addr").strip()))
            continue
        addresses = EMAIL_IN_TEXT_RE.findall(chunk)
        if addresses:
            pairs.extend(("", address) for address in addresses)
        else:
            pairs.append((chunk.strip('"'), ""))
    return pairs


def parse_address_list(message, header_name: str) -> list[dict]:
    addresses = []
    for raw in message.get_all(header_name, []) or []:
        decoded = decode_header_value(raw)
        for name, address in split_address_text(decoded):
            name = (name or "").strip()
            address = (address or "").strip().strip("<>")
            if not address and not name:
                continue
            addresses.append({"name": name, "address": address})
    return addresses


def parse_return_path(message) -> str:
    raw = message.get("Return-Path")
    if not raw:
        return ""
    decoded = decode_header_value(raw).strip()
    if decoded in ("<>", ""):
        return "<>"  # 반송 주소 비움(null sender)
    for _, address in split_address_text(decoded):
        if address:
            return address.strip("<>")
    return decoded.strip("<>")


# --------------------------------------------------------------------------
# 인증 결과·경로
# --------------------------------------------------------------------------


def parse_auth_results(message) -> dict:
    """Authentication-Results(없으면 Received-SPF)에서 spf/dkim/dmarc 판정을 뽑는다."""
    raw_headers = [str(item) for item in (message.get_all("Authentication-Results") or [])]
    results: dict[str, str] = {}
    for raw in raw_headers:
        for method, verdict in AUTH_RE.findall(raw):
            results.setdefault(method.lower(), verdict.lower())

    if "spf" not in results:
        received_spf = message.get("Received-SPF")
        if received_spf:
            token = str(received_spf).strip().split()[0].lower().rstrip(";")
            if token:
                results["spf"] = token
                raw_headers.append(f"Received-SPF: {received_spf}")

    return {
        "spf": results.get("spf"),
        "dkim": results.get("dkim"),
        "dmarc": results.get("dmarc"),
        "headers": raw_headers,
    }


def parse_received(raw: str) -> dict:
    """Received 헤더 한 줄에서 from/by 서버, IP, 시각을 뽑는다."""
    text = " ".join(str(raw).split())
    from_host = by_host = ""
    match = re.search(r"\bfrom\s+([^\s;(]+)", text, re.IGNORECASE)
    if match:
        from_host = match.group(1).strip("()<>[]")
    match = re.search(r"\bby\s+([^\s;(]+)", text, re.IGNORECASE)
    if match:
        by_host = match.group(1).strip("()<>[]")

    ip = ""
    ipv6 = IPV6_BRACKET_RE.search(text)
    match = IPV4_RE.search(text)
    if match:
        ip = match.group(0)
    elif ipv6:
        ip = ipv6.group(1)

    moment = None
    if ";" in text:
        moment = parse_datetime_header(text.rsplit(";", 1)[1].strip())
    if moment is None:
        match = re.search(
            r"(\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})", text
        )
        if match:
            moment = parse_datetime_header(match.group(1))

    return {
        "from_host": from_host,
        "by_host": by_host,
        "ip": ip,
        "timestamp_utc": iso_utc(moment) if moment else None,
        "raw": text[:400],
    }


def parse_received_hops(message) -> list[dict]:
    """Received 헤더를 발신 → 수신 순으로 정렬해 번호를 붙인다.

    메일 헤더는 최근에 붙은 것이 위에 오므로, 목록을 뒤집어야 실제 전달
    순서(첫 홉이 보낸 쪽)가 된다. 다만 중간 서버가 헤더를 제멋대로 붙이는
    경우도 있어, 순서 자체를 증거로 삼지 말고 시각과 IP를 함께 본다.
    """
    raws = message.get_all("Received", []) or []
    hops = []
    for index, raw in enumerate(reversed(raws), start=1):
        hop = parse_received(raw)
        hop["hop"] = index
        hops.append(hop)
    return hops


# --------------------------------------------------------------------------
# 본문·URL·첨부
# --------------------------------------------------------------------------


def decode_rfc2231(value: str) -> str:
    """`UTF-8''%EB%B3%B4...` 형태의 값을 원래 문자열로 돌린다."""
    value = value.strip().strip('"')
    if "''" not in value:
        return value
    charset, _, encoded = value.partition("''")
    try:
        return unquote(encoded, encoding=charset or "utf-8", errors="replace")
    except LookupError:
        return unquote(encoded)


def part_filename(part) -> str:
    """파트의 파일명을 RFC 2231("filename*")·RFC 2047·8비트 헤더까지 해석한다.

    헤더 원문을 먼저 제대로 된 텍스트로 되돌린 뒤(8비트 헤더 포함) `filename*`을
    먼저 본다. 같은 헤더에 ASCII `filename`과 `filename*`이 함께 오면 앞의 것은
    클라이언트 호환용 축약인 경우가 많아, 사람이 실제로 보는 이름은 뒤쪽이다.
    """
    for header_name in ("Content-Disposition", "Content-Type"):
        text = decode_header_value(part.get(header_name))
        if not text:
            continue
        match = re.search(r"filename\*\s*=\s*(\"[^\"]*\"|[^;]+)", text, re.IGNORECASE)
        if match:
            decoded = decode_rfc2231(match.group(1))
            if decoded:
                return decoded.strip()

    proxy = Message()
    for header_name in ("Content-Disposition", "Content-Type"):
        text = decode_header_value(part.get(header_name))
        if not text:
            continue
        try:
            proxy[header_name] = text
        except (TypeError, ValueError):  # 줄바꿈 등이 남은 깨진 헤더
            continue
    try:
        name = proxy.get_filename()
    except Exception:
        name = None
    if name:
        return repair_surrogates(str(name)).strip()

    # 임시 파싱이 실패하면 원래 파트의 파라미터에서라도 건진다.
    fallback = ""
    for header_name in ("content-disposition", "content-type"):
        try:
            params = part.get_params(header=header_name) or []
        except Exception:  # 깨진 파라미터는 무시
            params = []
        for key, value in params:
            if str(key).lower() not in ("filename", "filename*", "name"):
                continue
            if isinstance(value, tuple) and len(value) == 3:
                charset, _language, text = value
                if isinstance(text, bytes):
                    decoded = text.decode(charset or "utf-8", errors="replace")
                else:
                    try:
                        decoded = text.encode("latin-1").decode(charset or "utf-8", errors="replace")
                    except (UnicodeEncodeError, LookupError):
                        decoded = str(text)
                return decode_header_value(decoded)
            if not fallback:
                fallback = str(value)
    return decode_header_value(fallback)


def collect_body(message) -> dict:
    """본문을 text/plain과 text/html로 나눠 모은다.

    미리보기에는 plain을 우선 쓰고(HTML은 태그를 벗겨서), URL 추출은 둘 다
    본다. HTML 메일은 링크가 href에만 있고 본문 텍스트에는 없기 때문이다.
    """
    plain, rich = [], []
    for part in message.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        if part_filename(part) or "attachment" in str(part.get("Content-Disposition") or "").lower():
            continue  # 본문이 아니라 text/plain 첨부(회의록 등)
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            text = payload.decode("utf-8", errors="replace")
        if content_type == "text/html":
            text = html.unescape(text)
            rich.append(text)
        else:
            plain.append(text)
    return {"plain": "\n".join(plain), "html": "\n".join(rich)}


def strip_html_tags(text: str) -> str:
    """미리보기용으로 HTML 태그를 걷어낸다(완전한 파서가 아니다)."""
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"[ \t]+", " ", text)


def extract_urls(body: str) -> list[dict]:
    counts: Counter = Counter()
    order: list[str] = []
    for match in URL_RE.finditer(body):
        url = clean_url(match.group(0))
        if not url:
            continue
        counts[url] += 1
        if url not in order:
            order.append(url)
    urls = []
    for url in order:
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
        except ValueError:
            host = ""
        urls.append({"value": url, "host": host, "count": counts[url]})
    return urls


def defang_text(text: str) -> str:
    def replace(match):
        url = clean_url(match.group(0))
        return defang(url, "url") if url else match.group(0)

    return URL_RE.sub(replace, text)


def split_extensions(filename: str) -> list[str]:
    name = (filename or "").strip().lower().rstrip(". ")
    return [part for part in name.split(".") if part]


def analyse_filename(filename: str) -> dict:
    """첨부 파일명만 보고 위험 신호(확장자·이중 확장자·방향 제어 문자)를 본다."""
    notes = []
    severity = "none"
    name = (filename or "").strip().rstrip(". ")
    extension = Path(name.lower()).suffix

    if any(char in BIDI_CONTROLS for char in name):
        notes.append("파일명에 방향 제어 문자(RLO 등)가 있어 확장자가 반대로 보일 수 있음")
        severity = "high"

    parts = split_extensions(filename)
    if extension in RISK_EXTENSIONS:
        notes.append(f"위험 확장자 {extension}")
        severity = "high"

    if len(parts) >= 3 and "." + parts[-1] in RISK_EXTENSIONS:
        decoy = "." + parts[-2]
        if decoy in DECOY_EXTENSIONS:
            # 예: invoice.pdf.exe, report.docx.js
            notes.append(f"이중 확장자({decoy} + .{parts[-1]})")
            severity = "high"

    return {"extension": extension, "notes": notes, "severity": severity}


def magic_conflict(payload: bytes, extension: str) -> str:
    for magic, kind, allowed in MAGIC_CHECKS:
        if payload.startswith(magic):
            return "" if extension in allowed else kind
    return ""


def collect_attachments(message) -> list[dict]:
    attachments = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part_filename(part)
        disposition = str(part.get("Content-Disposition") or "").lower()
        maintype = part.get_content_maintype()
        if not filename and "attachment" not in disposition:
            # text/plain 본문 조각까지 첨부로 세지 않는다.
            if maintype != "application":
                continue
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = b""
        content_type = part.get_content_type()
        info = analyse_filename(filename or "(이름 없음)")
        severity = info["severity"]
        notes = list(info["notes"])

        kind = magic_conflict(payload, info["extension"])
        if kind:
            notes.append(f"내용은 {kind} 인데 확장자는 {info['extension'] or '없음'}")
            severity = "high"

        expected = EXT_CONTENT_TYPES.get(info["extension"])
        if expected and content_type not in expected:
            notes.append(f"Content-Type({content_type})이 확장자와 맞지 않음")
            if severity == "none":
                severity = "medium"

        if info["extension"] in {".zip", ".iso", ".rar", ".7z", ".img"}:
            notes.append("압축·이미지 컨테이너: 내부 파일은 이 도구가 열어 보지 않음")

        attachments.append(
            {
                "filename": filename or "(이름 없음)",
                "content_type": content_type,
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest() if payload else "",
                "severity": severity,
                "notes": notes,
            }
        )
    return attachments


# --------------------------------------------------------------------------
# 위조·의심 신호
# --------------------------------------------------------------------------


AUTH_SEVERITY = {
    "spf": {"fail": "high", "softfail": "medium", "none": "low",
            "permerror": "low", "temperror": "low", "neutral": "low"},
    "dkim": {"fail": "medium", "none": "low", "permerror": "low", "temperror": "low"},
    "dmarc": {"fail": "high", "none": "low", "permerror": "low", "temperror": "low"},
}


def display_name_notes(name: str, from_domain: str) -> list[dict]:
    """표시 이름 안에 숨은 주소·도메인·서비스명을 찾는다."""
    findings = []
    name = (name or "").strip()
    if not name:
        return findings
    base = registrable_domain(from_domain)

    for embedded in EMAIL_IN_TEXT_RE.findall(name):
        if registrable_domain(address_domain(embedded)) != base:
            findings.append(
                {
                    "rule": "display_name_email",
                    "severity": "high",
                    "detail": f"표시 이름에 다른 도메인의 주소({embedded})가 들어 있습니다. "
                              f"실제 발신 도메인은 {from_domain or '-'} 입니다.",
                    "evidence": name,
                }
            )
            break

    if re.search(r"https?://|www\.", name, re.IGNORECASE):
        findings.append(
            {
                "rule": "display_name_url",
                "severity": "high",
                "detail": "표시 이름에 URL이 들어 있습니다.",
                "evidence": name,
            }
        )
    else:
        for domain in DOMAIN_IN_TEXT_RE.findall(name):
            if registrable_domain(domain) != base:
                findings.append(
                    {
                        "rule": "display_name_domain",
                        "severity": "medium",
                        "detail": f"표시 이름에 발신 도메인과 다른 도메인({domain})이 있습니다.",
                        "evidence": name,
                    }
                )
                break

    lowered = name.lower()
    domain_text = (from_domain or "").lower()
    for brand in BRAND_KEYWORDS:
        if brand in lowered and brand.replace(" ", "") not in domain_text.replace("-", ""):
            findings.append(
                {
                    "rule": "brand_impersonation",
                    "severity": "medium",
                    "detail": f"표시 이름에 '{brand}'가 있지만 발신 도메인({from_domain or '-'})에 "
                              "같은 이름이 없습니다. 서비스 사칭인지 확인하세요.",
                    "evidence": name,
                }
            )
            break

    return findings


def analyse_message(path: Path, *, defang_output: bool = False) -> dict:
    data = path.read_bytes()
    message = BytesParser().parsebytes(data)

    from_list = parse_address_list(message, "From")
    reply_to = parse_address_list(message, "Reply-To")
    to_list = parse_address_list(message, "To")
    cc_list = parse_address_list(message, "Cc")
    return_path = parse_return_path(message)
    subject = decode_header_value(message.get("Subject"))
    date_moment = parse_datetime_header(message.get("Date"))
    message_id = decode_header_value(message.get("Message-ID"))

    from_domain = address_domain(from_list[0]["address"]) if from_list else ""
    from_base = registrable_domain(from_domain)
    reply_bases = sorted({registrable_domain(address_domain(item["address"]))
                          for item in reply_to if item["address"]})
    return_path_domain = address_domain(return_path)
    return_base = registrable_domain(return_path_domain)

    auth = parse_auth_results(message)
    hops = parse_received_hops(message)
    body = collect_body(message)
    urls = extract_urls(body["plain"] + "\n" + body["html"])
    attachments = collect_attachments(message)

    findings: list[dict] = []

    def add(rule, severity, detail, evidence=None):
        findings.append(
            {"rule": rule, "severity": severity, "detail": detail, "evidence": evidence or ""}
        )

    # 1) 주소 불일치 -----------------------------------------------------------------
    if from_base and reply_bases and any(base and base != from_base for base in reply_bases):
        add(
            "reply_to_mismatch", "medium",
            f"From 도메인({from_domain})과 Reply-To 도메인({', '.join(reply_bases)})이 다릅니다. "
            "답장이 다른 곳으로 가도록 만든 메일인지 확인하세요.",
            "; ".join(item["address"] for item in reply_to if item["address"]),
        )
    if from_base and return_base and return_base != from_base:
        add(
            "return_path_mismatch", "medium",
            f"From 도메인({from_domain})과 Return-Path 도메인({return_path_domain})이 다릅니다. "
            "발송 대행사나 메일링 리스트에서도 흔히 생기므로 인증 결과와 함께 보세요.",
            return_path,
        )

    # 2) 인증 결과 ------------------------------------------------------------------
    auth_seen = False
    for method in AUTH_METHODS:
        verdict = auth.get(method)
        if not verdict:
            continue
        auth_seen = True
        severity = AUTH_SEVERITY[method].get(verdict)
        if not severity:
            continue
        add(
            f"{method}_{verdict}", severity,
            f"{method.upper()} 판정이 '{verdict}' 입니다. 수신 서버가 남긴 Authentication-Results "
            "기준이며, 발신 도메인이 그 메일을 보낼 권한이 있는지에 대한 답입니다.",
            "; ".join(auth["headers"])[:600],
        )
    if not auth_seen:
        add(
            "auth_results_missing", "low",
            "Authentication-Results 헤더가 없어 SPF/DKIM/DMARC 판정을 확인할 수 없습니다. "
            "헤더가 잘렸거나, 인증 검사를 하지 않는 서버를 거쳤을 수 있습니다.",
        )

    # 3) 표시 이름 ------------------------------------------------------------------
    for item in from_list:
        findings.extend(display_name_notes(item["name"], from_domain))

    # 4) 본문 URL -------------------------------------------------------------------
    url_rows = []
    for url in urls:
        host = url["host"]
        shown = defang(url["value"], "url") if defang_output else url["value"]
        shown_host = defang(host, "url") if (defang_output and host) else host
        if host and IPV4_RE.fullmatch(host):
            add("url_ip_literal", "medium",
                f"URL이 도메인 대신 IP 주소({host})를 직접 가리킵니다.", shown)
        if host.startswith("xn--") or ".xn--" in host:
            add("url_punycode", "medium",
                f"URL 호스트({host})가 퓨니코드로 표기돼 있어 비슷하게 보이는 문자를 쓸 수 있습니다.",
                shown)
        try:
            split = urlsplit(url["value"])
        except ValueError:
            split = None
        if split and (split.username or split.password):
            add("url_userinfo", "high",
                "URL에 사용자 정보(@ 앞부분)가 들어 있어 실제 접속 도메인을 가릴 수 있습니다.",
                shown)
        url_rows.append({"value": shown, "host": shown_host, "count": url["count"]})

    # 5) 첨부 ----------------------------------------------------------------------
    for attachment in attachments:
        if attachment["severity"] == "none":
            continue
        severity = attachment["severity"]
        rule = "attachment_risky" if "위험 확장자" in " ".join(attachment["notes"]) else "attachment_suspicious"
        if "이중 확장자" in " ".join(attachment["notes"]):
            rule = "attachment_double_extension"
        if "방향 제어 문자" in " ".join(attachment["notes"]):
            rule = "attachment_bidi"
        if "내용은" in " ".join(attachment["notes"]):
            rule = "attachment_content_mismatch"
        add(rule, severity,
            f"첨부 `{attachment['filename']}`: " + "; ".join(attachment["notes"]),
            attachment["sha256"])

    severity_rank = {name: index for index, name in enumerate(SEVERITIES)}
    highest = "none"
    for finding in findings:
        if highest == "none" or severity_rank[finding["severity"]] < severity_rank[highest]:
            highest = finding["severity"]

    preview = body["plain"].strip()
    if not preview:
        preview = strip_html_tags(body["html"]).strip()
    preview = preview[:BODY_PREVIEW_CHARS]
    if defang_output:
        preview = defang_text(preview)

    return {
        "path": str(path),
        "size_bytes": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "subject": subject,
        "date_utc": iso_utc(date_moment) if date_moment else None,
        "message_id": message_id,
        "from": from_list,
        "reply_to": reply_to,
        "return_path": return_path,
        "to": to_list,
        "cc": cc_list,
        "from_domain": from_domain,
        "reply_to_domains": reply_bases,
        "return_path_domain": return_path_domain,
        "auth_results": {
            "spf": auth["spf"],
            "dkim": auth["dkim"],
            "dmarc": auth["dmarc"],
            "headers": auth["headers"][:5],
        },
        "received_hops": hops,
        "body_preview": preview,
        "urls": url_rows,
        "attachments": attachments,
        "findings": findings,
        "severity": highest,
    }


def analyse_paths(paths, *, defang_output: bool = False) -> dict:
    targets: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found = [item for item in sorted(path.rglob("*"))
                     if item.is_file() and not item.is_symlink()
                     and item.suffix.lower() == ".eml"]
            if not found:
                raise ValueError(f".eml 파일이 없습니다: {path}")
            targets.extend(found)
        elif path.is_file():
            targets.append(path)
        else:
            raise ValueError(f"파일 또는 디렉터리가 아닙니다: {path}")

    messages, errors = [], []
    for path in targets:
        try:
            messages.append(analyse_message(path, defang_output=defang_output))
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": str(exc)})

    by_severity = Counter()
    by_rule = Counter()
    for item in messages:
        for finding in item["findings"]:
            by_severity[finding["severity"]] += 1
            by_rule[finding["rule"]] += 1

    attachments = [att for item in messages for att in item["attachments"]]
    risky = [att for att in attachments if att["severity"] != "none"]

    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.email_forensics",
        "generated_at": iso_utc(datetime.now(timezone.utc)),
        "options": {"defanged": bool(defang_output)},
        "summary": {
            "messages": len(messages),
            "suspicious_messages": sum(1 for item in messages if item["severity"] != "none"),
            "findings": sum(len(item["findings"]) for item in messages),
            "by_severity": {name: by_severity.get(name, 0) for name in SEVERITIES},
            "by_rule": dict(by_rule.most_common()),
            "attachments": len(attachments),
            "risky_attachments": len(risky),
        },
        "messages": messages,
        "errors": errors,
    }


# --------------------------------------------------------------------------
# 리포트
# --------------------------------------------------------------------------


def _address_text(items: list[dict]) -> str:
    parts = []
    for item in items:
        if item["name"] and item["address"]:
            parts.append(f"{item['name']} <{item['address']}>")
        elif item["address"]:
            parts.append(item["address"])
        elif item["name"]:
            parts.append(item["name"])
    return ", ".join(parts) or "-"


def _auth_text(auth: dict) -> str:
    parts = [f"{method.upper()}={auth.get(method) or '-'}" for method in AUTH_METHODS]
    return " / ".join(parts)


def to_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "# 메일 포렌식 분석 결과",
        "",
        f"- 생성: {report['generated_at']}",
        f"- 분석 메일: {summary['messages']}통"
        f" (확인 필요 {summary['suspicious_messages']}통)",
        f"- 확인 항목: high {summary['by_severity']['high']}건 /"
        f" medium {summary['by_severity']['medium']}건 /"
        f" low {summary['by_severity']['low']}건",
        f"- 첨부파일: {summary['attachments']}개 (위험 표시 {summary['risky_attachments']}개)",
        "",
    ]
    if report["errors"]:
        lines.append("읽지 못한 파일: " + ", ".join(
            f"`{item['path']}` ({item['error']})" for item in report["errors"]))
        lines.append("")

    lines += ["## 한눈에", ""]
    lines += ["| 파일 | 제목 | From | 인증 | 확인 |", "| --- | --- | --- | --- | --- |"]
    for item in report["messages"]:
        lines.append(
            f"| `{Path(item['path']).name}` | {item['subject'] or '-'} |"
            f" {_address_text(item['from'])} | {_auth_text(item['auth_results'])} |"
            f" {len(item['findings'])}건 ({item['severity']}) |"
        )
    lines.append("")

    for item in report["messages"]:
        lines += [f"## `{item['path']}`", ""]
        lines.append(f"- 제목: {item['subject'] or '-'}")
        lines.append(f"- 보낸 시각(UTC): {item['date_utc'] or '해석 불가'}")
        lines.append(f"- Message-ID: `{item['message_id'] or '-'}`")
        lines.append(f"- From: {_address_text(item['from'])}")
        lines.append(f"- Reply-To: {_address_text(item['reply_to'])}")
        lines.append(f"- Return-Path: `{item['return_path'] or '-'}`")
        if item["to"]:
            lines.append(f"- To: {_address_text(item['to'])}")
        if item["cc"]:
            lines.append(f"- Cc: {_address_text(item['cc'])}")
        lines.append(f"- 인증: {_auth_text(item['auth_results'])}")
        lines.append(f"- 파일 SHA-256: `{item['file_sha256']}`")

        lines += ["", "### 경로(Received, 발신 → 수신)", ""]
        if item["received_hops"]:
            for hop in item["received_hops"]:
                lines.append(
                    f"{hop['hop']}. `{hop['ip'] or 'IP 없음'}`"
                    f" from {hop['from_host'] or '-'} → by {hop['by_host'] or '-'}"
                    f" / {hop['timestamp_utc'] or '시각 없음'}"
                )
        else:
            lines.append("_Received 헤더 없음_")

        lines += ["", f"### URL ({len(item['urls'])})", ""]
        if item["urls"]:
            for url in item["urls"]:
                lines.append(f"- `{url['value']}` ({url['count']}회, 호스트 {url['host'] or '-'})")
        else:
            lines.append("_본문에서 URL을 찾지 못했습니다._")

        lines += ["", f"### 첨부 ({len(item['attachments'])})", ""]
        if item["attachments"]:
            lines += ["| 파일명 | Content-Type | 크기 | SHA-256 | 위험 |",
                      "| --- | --- | --- | --- | --- |"]
            for attachment in item["attachments"]:
                lines.append(
                    f"| `{attachment['filename']}` | {attachment['content_type']} |"
                    f" {human_bytes(attachment['size_bytes'])} |"
                    f" `{attachment['sha256'][:16]}…` | {attachment['severity']} |"
                )
            for attachment in item["attachments"]:
                if attachment["notes"]:
                    lines.append(
                        f"- `{attachment['filename']}`: " + "; ".join(attachment["notes"]))
        else:
            lines.append("_첨부 없음_")

        lines += ["", "### 확인 항목", ""]
        if item["findings"]:
            for finding in item["findings"]:
                lines.append(f"- **[{finding['severity']}]** `{finding['rule']}` — {finding['detail']}")
                if finding["evidence"] and finding["rule"].startswith(("display_name", "brand")):
                    lines.append(f"  - 근거: {finding['evidence']}")
        else:
            lines.append("_두드러진 신호 없음_")

        if item["body_preview"]:
            lines += ["", "### 본문 앞부분", "", "```", item["body_preview"], "```"]
        lines.append("")

    lines += [
        "## 읽는 법",
        "",
        "여기 표시된 것은 확정된 피싱 판정이 아니라 사람이 확인할 후보다.",
        "인증 실패(SPF/DKIM/DMARC) 한 가지로 악성이라 말할 수 없고, 반대로 세 가지가",
        "모두 통과해도 정상 계정이 탈취된 메일은 통과한다. 표시 이름 사칭 탐지는",
        "서비스 이름 목록에 기대는 휴리스틱이라 브랜드마다 잡히는 정도가 다르다.",
        "첨부 SHA-256은 사내에서 같은 파일이 다른 메일에 또 왔는지, 외부 평판",
        "조회(VirusTotal 등)에 물어볼 때 쓰는 값이다. 이 도구는 첨부를 실행하거나",
        "압축을 풀지 않는다.",
        "",
    ]
    return "\n".join(lines)


def format_console(report: dict) -> str:
    summary = report["summary"]
    lines = [
        f"[email] 메일 {summary['messages']}통 분석, 확인 필요 {summary['suspicious_messages']}통,"
        f" 항목 {summary['findings']}건"
        f" (high {summary['by_severity']['high']} /"
        f" medium {summary['by_severity']['medium']} /"
        f" low {summary['by_severity']['low']})",
    ]
    for item in report["messages"]:
        lines.append(f"  {item['path']}")
        lines.append(f"    제목: {item['subject'] or '-'}")
        lines.append(f"    From: {_address_text(item['from'])}")
        auth = item["auth_results"]
        lines.append(
            f"    인증: SPF={auth['spf'] or '-'} DKIM={auth['dkim'] or '-'}"
            f" DMARC={auth['dmarc'] or '-'}"
        )
        for finding in item["findings"][:8]:
            lines.append(f"    [{finding['severity']}] {finding['rule']}: {finding['detail']}")
        if len(item["findings"]) > 8:
            lines.append(f"    … 외 {len(item['findings']) - 8}건")
    for error in report["errors"]:
        lines.append(f"  건너뜀: {error['path']} ({error['error']})")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.email_forensics",
        description="메일(.eml) 헤더·경로·첨부·URL 위조 신호 분석",
    )
    parser.add_argument("paths", nargs="+", help="분석할 .eml 파일 또는 디렉터리")
    parser.add_argument(
        "--format", choices=["console", "json", "markdown"], default="console",
        help="출력 형식 (기본: console)",
    )
    parser.add_argument("-o", "--output", help="리포트 파일 경로")
    parser.add_argument("--json", action="store_true", help="--format json 과 같음")
    parser.add_argument(
        "--defang", action="store_true",
        help="URL을 hxxp/[.] 형태로 바꿔 공유하기 좋게 출력",
    )
    parser.add_argument(
        "--fail-on", choices=["none", "medium", "high"], default="none",
        help="이 심각도 이상의 항목이 있으면 종료 코드 1 (기본: none)",
    )
    parser.add_argument(
        "--fail-on-suspicious", action="store_true",
        help="--fail-on medium 과 같음(의심 신호가 하나라도 있으면 실패)",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    fmt = "json" if args.json else args.format
    try:
        report = analyse_paths(args.paths, defang_output=args.defang)
        if fmt == "markdown":
            text = to_markdown(report)
        elif fmt == "json":
            text = json.dumps(report, ensure_ascii=False, indent=2)
        else:
            text = format_console(report)

        if args.output:
            ensure_parent(args.output).write_text(text + "\n", encoding="utf-8")
            print(format_console(report), file=sys.stderr)
            print(f"리포트 저장: {args.output}", file=sys.stderr)
        else:
            print(text)

        threshold = args.fail_on
        if args.fail_on_suspicious and threshold == "none":
            threshold = "medium"
        if threshold != "none":
            limit = SEVERITIES.index(threshold)
            hit = any(
                SEVERITIES.index(finding["severity"]) <= limit
                for item in report["messages"]
                for finding in item["findings"]
            )
            if hit:
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
