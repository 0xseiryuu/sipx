"""SIP message parsing, building and Digest authentication.

The parser is intentionally dependency-free and tolerant.  It is designed for
pcap analysis and for building lab requests, not for use as a SIP stack.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Iterable, Sequence


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

COMPACT_HEADERS = {
    "v": "via",
    "f": "from",
    "t": "to",
    "i": "call-id",
    "m": "contact",
    "l": "content-length",
    "c": "content-type",
    "s": "subject",
    "k": "supported",
    "o": "event",
    "e": "content-encoding",
    "u": "allow-events",
    "r": "refer-to",
    "b": "referred-by",
    "x": "session-expires",
}

SIP_METHODS = {
    "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER", "MESSAGE",
    "SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO", "UPDATE", "PRACK", "REFER",
}

REASONS = {
    100: "Trying", 180: "Ringing", 181: "Call Is Being Forwarded",
    182: "Queued", 183: "Session Progress", 200: "OK", 202: "Accepted",
    300: "Multiple Choices", 301: "Moved Permanently", 302: "Moved Temporarily",
    305: "Use Proxy", 380: "Alternative Service", 400: "Bad Request",
    401: "Unauthorized", 402: "Payment Required", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable",
    407: "Proxy Authentication Required", 408: "Request Timeout",
    410: "Gone", 413: "Request Entity Too Large", 414: "Request-URI Too Long",
    415: "Unsupported Media Type", 416: "Unsupported URI Scheme",
    420: "Bad Extension", 421: "Extension Required", 423: "Interval Too Brief",
    480: "Temporarily Unavailable", 481: "Call/Transaction Does Not Exist",
    482: "Loop Detected", 483: "Too Many Hops", 484: "Address Incomplete",
    485: "Ambiguous", 486: "Busy Here", 487: "Request Terminated",
    488: "Not Acceptable Here", 491: "Request Pending", 493: "Undecipherable",
    500: "Server Internal Error", 501: "Not Implemented", 502: "Bad Gateway",
    503: "Service Unavailable", 504: "Server Time-out", 505: "Version Not Supported",
    513: "Message Too Large", 600: "Busy Everywhere", 603: "Decline",
    604: "Does Not Exist Anywhere", 606: "Not Acceptable",
}


def new_branch() -> str:
    return "z9hG4bK" + uuid.uuid4().hex


def new_call_id(host: str = "sipx") -> str:
    return uuid.uuid4().hex + "@" + host


def new_tag() -> str:
    return uuid.uuid4().hex[:10]


def md5_hex(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def short(value: str | None, width: int = 28) -> str:
    if not value:
        return "-"
    value = str(value)
    return value if len(value) <= width else value[: max(1, width - 1)] + "…"


def quote_display(value: str | None) -> str:
    if not value:
        return ""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}" '


def split_header_value(value: str) -> list[str]:
    """Split a comma separated header while respecting quotes and <...>."""
    result: list[str] = []
    current: list[str] = []
    quoted = False
    angle = 0
    escaped = False
    for ch in value:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and quoted:
            current.append(ch)
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
            current.append(ch)
            continue
        if not quoted:
            if ch == "<":
                angle += 1
            elif ch == ">" and angle:
                angle -= 1
            elif ch == "," and angle == 0:
                result.append("".join(current).strip())
                current = []
                continue
        current.append(ch)
    if current:
        result.append("".join(current).strip())
    return [item for item in result if item]


def parse_params(value: str) -> dict[str, str | None]:
    """Parse ``;a=1;b;c="x,y"`` into a dict (lower-case keys)."""
    result: dict[str, str | None] = {}
    if not value:
        return result
    for part in _split_params(value):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] == '"':
                val = val[1:-1].replace('\\"', '"')
            result[key.strip().lower()] = val
        else:
            result[part.strip().lower()] = None
    return result


def _split_params(value: str) -> list[str]:
    result: list[str] = []
    current: list[str] = []
    quoted = False
    escaped = False
    for ch in value:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and quoted:
            current.append(ch)
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
            current.append(ch)
            continue
        if ch == ";" and not quoted:
            result.append("".join(current))
            current = []
            continue
        current.append(ch)
    result.append("".join(current))
    return result


# ---------------------------------------------------------------------------
# URI / name-addr
# ---------------------------------------------------------------------------

@dataclass
class SipURI:
    raw: str
    scheme: str = "sip"
    user: str | None = None
    password: str | None = None
    host: str = ""
    port: int | None = None
    params: dict[str, str | None] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def userhost(self) -> str:
        return f"{self.user}@{self.host}" if self.user else self.host

    @property
    def hostport(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host

    def __str__(self) -> str:
        return self.raw


def parse_uri(value: str) -> SipURI:
    raw = value.strip()
    if not raw:
        return SipURI(raw="")
    # Strip surrounding angle brackets if present.
    if raw.startswith("<") and raw.endswith(">"):
        raw = raw[1:-1].strip()
    scheme, sep, rest = raw.partition(":")
    if not sep:
        return SipURI(raw=raw, scheme="sip", host=raw)
    scheme = scheme.lower()
    if scheme not in ("sip", "sips", "tel"):
        # Not a SIP URI; keep it as an opaque string.
        return SipURI(raw=raw, scheme=scheme, host=rest)
    headers: dict[str, str] = {}
    if "?" in rest:
        rest, query = rest.split("?", 1)
        for item in query.split("&"):
            key, _, val = item.partition("=")
            headers[key] = val
    params: dict[str, str | None] = {}
    if scheme in ("sip", "sips"):
        # Parameters after host:port.  The user part can contain ';' only in
        # rare escaped forms, so split from the right of the host.
        base, *param_parts = _split_uri_params(rest)
        if param_parts:
            params = parse_params(";" + ";".join(param_parts))
        rest = base
        user = password = None
        hostport = rest
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            if ":" in userinfo:
                user, password = userinfo.split(":", 1)
            else:
                user = userinfo
        host = hostport
        port = None
        if hostport.startswith("["):
            # IPv6 literal
            end = hostport.find("]")
            if end != -1:
                host = hostport[1:end]
                tail = hostport[end + 1:]
                if tail.startswith(":") and tail[1:].isdigit():
                    port = int(tail[1:])
        elif ":" in hostport:
            maybe_host, maybe_port = hostport.rsplit(":", 1)
            if maybe_port.isdigit():
                host, port = maybe_host, int(maybe_port)
        return SipURI(raw=raw, scheme=scheme, user=user, password=password,
                      host=host, port=port, params=params, headers=headers)
    # tel: URI
    return SipURI(raw=raw, scheme=scheme, user=rest.split(";")[0], host="",
                  params=parse_params(";" + ";".join(rest.split(";")[1:])))


def _split_uri_params(value: str) -> list[str]:
    """Split ``host;transport=udp;ob`` without mangling IPv6 literals."""
    if value.startswith("["):
        end = value.find("]")
        if end != -1:
            base = value[: end + 1]
            tail = value[end + 1:]
            return [base] + (tail.split(";")[1:] if ";" in tail else [])
    parts = value.split(";")
    return [parts[0]] + parts[1:] if len(parts) > 1 else [value]


@dataclass
class NameAddr:
    raw: str
    display: str | None
    uri: str
    params: dict[str, str | None] = field(default_factory=dict)

    @property
    def parsed_uri(self) -> SipURI:
        return parse_uri(self.uri)

    @property
    def tag(self) -> str | None:
        tag = self.params.get("tag")
        return tag if tag else None

    @property
    def user(self) -> str | None:
        return self.parsed_uri.user

    @property
    def host(self) -> str:
        return self.parsed_uri.host


def parse_name_addr(value: str | None) -> NameAddr:
    if not value:
        return NameAddr(raw="", display=None, uri="")
    raw = value.strip()
    params: dict[str, str | None] = {}
    display: str | None = None
    uri = raw
    match = re.match(r'^\s*(?:"((?:[^"\\]|\\.)*)"|([^<]*?))?\s*<([^>]+)>\s*(.*)$', raw, re.S)
    if match:
        display = match.group(1) if match.group(1) is not None else (match.group(2) or "").strip() or None
        if display is not None:
            display = display.replace('\\"', '"').replace("\\\\", "\\")
        uri = match.group(3).strip()
        tail = match.group(4) or ""
        if tail.strip().startswith(";"):
            params = parse_params(tail.strip())
    else:
        # No angle brackets: URI plus header parameters.
        base, *tail = _split_uri_params(raw)
        uri = base
        if tail:
            params = parse_params(";" + ";".join(tail))
    return NameAddr(raw=raw, display=display, uri=uri, params=params)


# ---------------------------------------------------------------------------
# SDP
# ---------------------------------------------------------------------------

@dataclass
class MediaDescription:
    kind: str
    port: int
    proto: str
    formats: list[str]
    address: str | None = None
    rtpmap: dict[int, str] = field(default_factory=dict)
    direction: str = "sendrecv"
    attributes: list[str] = field(default_factory=list)

    @property
    def payload_types(self) -> list[int]:
        result = []
        for item in self.formats:
            try:
                result.append(int(item))
            except ValueError:
                pass
        return result


@dataclass
class SdpInfo:
    raw: str
    address: str | None = None
    media: list[MediaDescription] = field(default_factory=list)

    def audio(self) -> MediaDescription | None:
        for item in self.media:
            if item.kind == "audio":
                return item
        return None


def parse_sdp(body: bytes | str | None) -> SdpInfo | None:
    if not body:
        return None
    if isinstance(body, bytes):
        text = body.decode("utf-8", "replace")
    else:
        text = body
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text.startswith("v="):
        return None
    info = SdpInfo(raw=text)
    session_address = None
    current: MediaDescription | None = None
    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key == "c":
            parts = value.split()
            if len(parts) >= 3 and parts[0] == "IN":
                if current is not None:
                    current.address = parts[2]
                else:
                    session_address = parts[2]
        elif key == "m":
            parts = value.split()
            if len(parts) >= 3:
                try:
                    port = int(parts[1].split("/")[0])
                except ValueError:
                    port = 0
                current = MediaDescription(kind=parts[0], port=port, proto=parts[2],
                                           formats=parts[3:])
                info.media.append(current)
        elif key == "a" and current is not None:
            current.attributes.append(value)
            if value.startswith("rtpmap:"):
                rest = value[len("rtpmap:"):]
                pt, _, codec = rest.partition(" ")
                try:
                    current.rtpmap[int(pt)] = codec.strip()
                except ValueError:
                    pass
            elif value in ("sendrecv", "sendonly", "recvonly", "inactive"):
                current.direction = value
    info.address = session_address
    for item in info.media:
        if not item.address:
            item.address = session_address
    return info


def sdp_codec_name(media: MediaDescription, payload_type: int) -> str:
    name = media.rtpmap.get(payload_type)
    if name:
        return name
    return {0: "PCMU/8000", 8: "PCMA/8000", 9: "G722/8000", 18: "G729/8000",
            101: "telephone-event/8000"}.get(payload_type, f"PT {payload_type}")


def build_sdp(local_ip: str, port: int, *, user: str = "sipx", session: str = "SIPX",
              payloads: Sequence[int] = (0, 8), direction: str = "sendrecv",
              telephone_event: int | None = None) -> str:
    formats = [str(payload) for payload in payloads]
    if telephone_event is not None:
        formats.append(str(telephone_event))
    lines = [
        "v=0",
        f"o={user} 1 1 IN IP4 {local_ip}",
        f"s={session}",
        f"c=IN IP4 {local_ip}",
        "t=0 0",
        f"m=audio {port} RTP/AVP " + " ".join(formats),
    ]
    if 0 in payloads:
        lines.append("a=rtpmap:0 PCMU/8000")
    if 8 in payloads:
        lines.append("a=rtpmap:8 PCMA/8000")
    if telephone_event is not None:
        lines.append(f"a=rtpmap:{telephone_event} telephone-event/8000")
        lines.append(f"a=fmtp:{telephone_event} 0-16")
    lines.append(f"a={direction}")
    return "\r\n".join(lines) + "\r\n"


# ---------------------------------------------------------------------------
# SIP message
# ---------------------------------------------------------------------------

@dataclass
class SipMessage:
    raw: bytes
    start_line: str
    headers: list[tuple[str, str]]
    body: bytes = b""
    src: str = ""
    dst: str = ""
    src_port: int = 0
    dst_port: int = 0
    timestamp: float = 0.0
    index: int = 0

    # -- generic access ---------------------------------------------------
    def get(self, name: str, default: str | None = None) -> str | None:
        key = COMPACT_HEADERS.get(name.lower(), name.lower())
        for hname, value in self.headers:
            if COMPACT_HEADERS.get(hname.lower(), hname.lower()) == key:
                return value
        return default

    def get_all(self, name: str) -> list[str]:
        key = COMPACT_HEADERS.get(name.lower(), name.lower())
        return [value for hname, value in self.headers
                if COMPACT_HEADERS.get(hname.lower(), hname.lower()) == key]

    def has(self, name: str) -> bool:
        return self.get(name) is not None

    @property
    def header_names(self) -> list[str]:
        return [h for h, _ in self.headers]

    @property
    def text(self) -> str:
        return self.raw.decode("utf-8", "replace")

    @property
    def body_text(self) -> str:
        return self.body.decode("utf-8", "replace")

    # -- start line -------------------------------------------------------
    @property
    def is_response(self) -> bool:
        return self.start_line.upper().startswith("SIP/2.0 ")

    @property
    def is_request(self) -> bool:
        return not self.is_response

    @property
    def method(self) -> str | None:
        if self.is_response:
            return None
        return self.start_line.split(" ", 1)[0].upper()

    @property
    def uri(self) -> str | None:
        if self.is_response:
            return None
        parts = self.start_line.split(" ")
        return parts[1] if len(parts) > 1 else None

    @property
    def status_code(self) -> int | None:
        if not self.is_response:
            return None
        parts = self.start_line.split(" ", 2)
        try:
            return int(parts[1])
        except (IndexError, ValueError):
            return None

    @property
    def reason(self) -> str:
        if not self.is_response:
            return ""
        parts = self.start_line.split(" ", 2)
        return parts[2] if len(parts) > 2 else ""

    # -- common headers ---------------------------------------------------
    @property
    def call_id(self) -> str | None:
        return self.get("Call-ID")

    @property
    def cseq(self) -> str | None:
        return self.get("CSeq")

    @property
    def cseq_num(self) -> int | None:
        value = self.cseq
        if not value:
            return None
        try:
            return int(value.split()[0])
        except (ValueError, IndexError):
            return None

    @property
    def cseq_method(self) -> str | None:
        value = self.cseq
        if not value:
            return None
        parts = value.split()
        return parts[1].upper() if len(parts) > 1 else None

    @property
    def from_addr(self) -> NameAddr:
        return parse_name_addr(self.get("From"))

    @property
    def to_addr(self) -> NameAddr:
        return parse_name_addr(self.get("To"))

    @property
    def from_uri(self) -> str:
        return self.from_addr.uri

    @property
    def to_uri(self) -> str:
        return self.to_addr.uri

    @property
    def from_tag(self) -> str | None:
        return self.from_addr.tag

    @property
    def to_tag(self) -> str | None:
        return self.to_addr.tag

    @property
    def contact_addr(self) -> NameAddr | None:
        value = self.get("Contact")
        if not value:
            return None
        return parse_name_addr(split_header_value(value)[0])

    @property
    def contact_uri(self) -> str | None:
        addr = self.contact_addr
        return addr.uri if addr else None

    @property
    def via(self) -> str | None:
        return self.get("Via")

    @property
    def branch(self) -> str | None:
        via = self.via
        if not via:
            return None
        params = parse_params(via.split(";", 1)[1] if ";" in via else "")
        return params.get("branch")

    @property
    def pai(self) -> list[NameAddr]:
        result: list[NameAddr] = []
        for value in self.get_all("P-Asserted-Identity"):
            for item in split_header_value(value):
                result.append(parse_name_addr(item))
        return result

    @property
    def rpid(self) -> list[NameAddr]:
        result: list[NameAddr] = []
        for value in self.get_all("Remote-Party-ID"):
            for item in split_header_value(value):
                result.append(parse_name_addr(item))
        return result

    @property
    def auth_header(self) -> str | None:
        return self.get("Authorization") or self.get("Proxy-Authorization")

    @property
    def auth_username(self) -> str | None:
        value = self.auth_header
        if not value:
            return None
        params = parse_auth_params(value)
        return params.get("username")

    @property
    def content_type(self) -> str | None:
        return self.get("Content-Type")

    @property
    def sdp(self) -> SdpInfo | None:
        return parse_sdp(self.body)

    def summary(self) -> str:
        if self.is_response:
            return f"{self.status_code} {self.reason}".strip()
        return f"{self.method} {self.uri}"

    def __str__(self) -> str:
        return self.text


def _colon_split(line: str) -> tuple[str, str] | None:
    idx = line.find(":")
    if idx <= 0:
        return None
    return line[:idx].strip(), line[idx + 1:].strip()


def parse_sip(data: bytes | str, *, src: str = "", dst: str = "",
              src_port: int = 0, dst_port: int = 0,
              timestamp: float = 0.0, index: int = 0) -> SipMessage | None:
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else bytes(data)
    text = raw.decode("utf-8", "replace")
    text = text.lstrip("\r\n")
    if not text:
        return None
    # Header/body delimiter: RFC uses CRLFCRLF, be tolerant of LFLF.
    if "\r\n\r\n" in text:
        head, body_text = text.split("\r\n\r\n", 1)
    elif "\n\n" in text:
        head, body_text = text.split("\n\n", 1)
    else:
        head, body_text = text, ""
    lines = re.split(r"\r\n|\n|\r", head)
    if not lines:
        return None
    start_line = lines[0].strip()
    if "SIP/2.0" not in start_line:
        return None
    headers: list[tuple[str, str]] = []
    current_name = None
    current_value: list[str] = []
    for line in lines[1:]:
        if not line:
            continue
        if line.startswith((" ", "\t")) and current_name is not None:
            current_value.append(line.strip())
            continue
        if current_name is not None:
            headers.append((current_name, " ".join(current_value).strip()))
            current_name = None
            current_value = []
        split = _colon_split(line)
        if split:
            current_name, value = split
            current_value = [value]
    if current_name is not None:
        headers.append((current_name, " ".join(current_value).strip()))

    # Use Content-Length when it is sane and shorter than the rest; otherwise
    # keep everything after the delimiter (captures sometimes contain padding).
    body = body_text.encode("utf-8", "replace")
    for name, value in headers:
        if name.lower() == "content-length":
            try:
                length = int(value.split(";")[0].strip())
            except (ValueError, IndexError):
                break
            if 0 <= length <= len(body):
                body = body[:length]
            break
    return SipMessage(raw=raw, start_line=start_line, headers=headers, body=body,
                      src=src, dst=dst, src_port=src_port, dst_port=dst_port,
                      timestamp=timestamp, index=index)


def looks_like_sip(data: bytes) -> bool:
    if not data:
        return False
    head = data[:64].lstrip(b"\r\n")
    if head.startswith(b"SIP/2.0 "):
        return True
    first = head.split(b" ", 1)[0].decode("ascii", "ignore").upper()
    return first in SIP_METHODS


# ---------------------------------------------------------------------------
# Digest authentication
# ---------------------------------------------------------------------------

@dataclass
class DigestChallenge:
    raw: str
    params: dict[str, str] = field(default_factory=dict)

    @property
    def algorithm(self) -> str:
        return (self.params.get("algorithm") or "MD5").upper()

    @property
    def qop(self) -> str:
        raw = self.params.get("qop", "")
        options = [x.strip() for x in raw.split(",") if x.strip()]
        if not options:
            return ""
        if "auth" in options:
            return "auth"
        if "auth-int" in options:
            return "auth-int"
        return options[0]

    @property
    def realm(self) -> str:
        return self.params.get("realm", "")

    @property
    def nonce(self) -> str:
        return self.params.get("nonce", "")

    @property
    def opaque(self) -> str | None:
        return self.params.get("opaque")

    @property
    def stale(self) -> bool:
        return str(self.params.get("stale", "")).lower() == "true"

    def summary(self) -> str:
        return (f"{self.algorithm} realm={self.realm!r} "
                f"qop={self.qop or '-'} nonce={short(self.nonce, 24)}")


def parse_auth_params(value: str) -> dict[str, str]:
    """Parse ``Digest username="x", realm="y", ...`` into a dict."""
    if not value:
        return {}
    _, _, rest = value.partition(" ")
    result: dict[str, str] = {}
    for match in re.finditer(r'([A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^,\s]+)', rest):
        key = match.group(1).lower()
        val = match.group(2)
        if len(val) >= 2 and val[0] == val[-1] == '"':
            val = val[1:-1].replace('\\"', '"')
        result[key] = val
    return result


def parse_challenges(messages: Iterable[SipMessage]) -> tuple[DigestChallenge | None, bool]:
    """Return the first Digest challenge and whether it was a proxy (407)."""
    for msg in messages:
        if msg.status_code == 401:
            raw = msg.get("WWW-Authenticate")
            proxy = False
        elif msg.status_code == 407:
            raw = msg.get("Proxy-Authenticate")
            proxy = True
        else:
            continue
        if not raw:
            continue
        # A WWW-Authenticate/Proxy-Authenticate header contains one challenge
        # whose parameters are comma-separated: parse the whole value first.
        # Splitting on commas would keep only the first parameter (realm).
        params = parse_auth_params(raw)
        if params.get("nonce") or params.get("realm"):
            return DigestChallenge(raw=raw, params=params), proxy
        # Fall back to a header that packs several challenges into one value.
        for item in split_header_value(raw):
            if not item.lower().startswith("digest "):
                continue
            params = parse_auth_params(item)
            if params:
                return DigestChallenge(raw=item, params=params), proxy
    return None, False


def digest_authorization(challenge: DigestChallenge, method: str, uri: str,
                         username: str, password: str, *, body: bytes = b"",
                         nc: int = 1, cnonce: str | None = None,
                         header: str = "Authorization") -> str:
    """Build a Digest ``Authorization``/``Proxy-Authorization`` value."""
    algorithm = challenge.algorithm
    base_algorithm = algorithm.replace("-SESS", "")
    if base_algorithm == "MD5":
        hash_fn = md5_hex
    elif base_algorithm == "SHA-256":
        hash_fn = sha256_hex
    else:
        raise ValueError(f"Unsupported Digest algorithm: {algorithm}")
    qop = challenge.qop
    cnonce = cnonce or secrets.token_hex(8)
    nc_value = f"{nc:08x}"
    realm = challenge.realm
    nonce = challenge.nonce

    ha1 = hash_fn(f"{username}:{realm}:{password}")
    if algorithm.endswith("-SESS"):
        ha1 = hash_fn(f"{ha1}:{nonce}:{cnonce}")
    if qop == "auth-int":
        body_hash = hash_fn(body.decode("utf-8", "replace") if body else "")
        ha2 = hash_fn(f"{method}:{uri}:{body_hash}")
    else:
        ha2 = hash_fn(f"{method}:{uri}")

    if qop:
        response = hash_fn(f"{ha1}:{nonce}:{nc_value}:{cnonce}:{qop}:{ha2}")
    else:
        response = hash_fn(f"{ha1}:{nonce}:{ha2}")

    username_value = username
    if str(challenge.params.get("userhash", "")).lower() == "true":
        username_value = hash_fn(f"{username}:{realm}")

    parts = [
        f'username="{username_value}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'response="{response}"',
    ]
    if challenge.params.get("algorithm"):
        parts.append(f"algorithm={challenge.params['algorithm']}")
    if qop:
        parts.extend([f"qop={qop}", f"nc={nc_value}", f'cnonce="{cnonce}"'])
    if challenge.opaque is not None:
        parts.append(f'opaque="{challenge.opaque}"')
    if challenge.params.get("charset"):
        parts.append(f"charset={challenge.params['charset']}")
    return "Digest " + ", ".join(parts)


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def _name_addr(uri: str, display: str | None = None, tag: str | None = None) -> str:
    value = f"{quote_display(display)}<{uri}>" if display else f"<{uri}>"
    if tag:
        value += f";tag={tag}"
    return value


def _normalize_branch(branch: str | None) -> str:
    if not branch:
        return new_branch()
    return branch if branch.startswith("z9hG4bK") else "z9hG4bK" + branch


def build_request(
    method: str,
    uri: str,
    *,
    from_uri: str,
    to_uri: str,
    call_id: str,
    cseq: int,
    via_host: str,
    via_port: int,
    branch: str | None = None,
    from_tag: str | None = None,
    to_tag: str | None = None,
    from_display: str | None = None,
    to_display: str | None = None,
    contact: str | None = None,
    headers: Sequence[tuple[str, str] | str] | None = None,
    body: bytes | str = b"",
    content_type: str | None = None,
    user_agent: str = "SIPX/1.0",
    max_forwards: int = 70,
    routes: Sequence[str] | None = None,
    authorization: str | None = None,
    proxy_authorization: str | None = None,
) -> str:
    method = method.upper()
    body_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    lines: list[str] = [f"{method} {uri} SIP/2.0"]
    lines.append(f"Via: SIP/2.0/UDP {via_host}:{via_port};branch={_normalize_branch(branch)};rport")
    lines.append(f"Max-Forwards: {max_forwards}")
    lines.append(f"From: {_name_addr(from_uri, from_display, from_tag)}")
    lines.append(f"To: {_name_addr(to_uri, to_display, to_tag)}")
    lines.append(f"Call-ID: {call_id}")
    lines.append(f"CSeq: {cseq} {method}")
    if contact:
        lines.append(f"Contact: <{contact}>")
    lines.append(f"User-Agent: {user_agent}")
    for route in routes or []:
        lines.append(f"Route: {route}")
    for item in headers or []:
        if isinstance(item, str):
            lines.append(item)
        else:
            lines.append(f"{item[0]}: {item[1]}")
    if proxy_authorization:
        lines.append("Proxy-Authorization: " + proxy_authorization)
    if authorization:
        lines.append("Authorization: " + authorization)
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    lines.append(f"Content-Length: {len(body_bytes)}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines) + body_bytes.decode("utf-8", "replace")


def build_response(request: SipMessage, code: int = 200, reason: str | None = None,
                   *, extra_headers: Sequence[tuple[str, str]] | None = None,
                   body: bytes | str = b"", content_type: str | None = None,
                   to_tag: str | None = None) -> str:
    reason = reason or REASONS.get(code, "OK")
    body_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    lines = [f"SIP/2.0 {code} {reason}"]
    for via in request.get_all("Via"):
        lines.append("Via: " + via)
    lines.append("From: " + (request.get("From") or ""))
    to_value = request.get("To") or ""
    if to_tag and ";tag=" not in to_value.lower():
        to_value += f";tag={to_tag}"
    lines.append("To: " + to_value)
    lines.append("Call-ID: " + (request.get("Call-ID") or ""))
    lines.append("CSeq: " + (request.get("CSeq") or ""))
    lines.append("Server: SIPX/1.0")
    for name, value in extra_headers or []:
        lines.append(f"{name}: {value}")
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    lines.append(f"Content-Length: {len(body_bytes)}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines) + body_bytes.decode("utf-8", "replace")
