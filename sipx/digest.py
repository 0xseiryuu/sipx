"""Extract SIP Digest material from a capture for offline Hashcat use.

The extractor uses SIPX's own SIP parser, so it does not need tshark.  It pairs
every authenticated request (``Authorization`` or ``Proxy-Authorization``) with
the final response of the same transaction.  By default only transactions that
the server accepted with a 2xx response are returned, which is the "200 OK"
confirmation the UI reports.

The generated record is Hashcat mode 11400 (SIP digest authentication, MD5).
It is a challenge/response record, not a plaintext password.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .dialogs import CaptureState, SipDialog
from .sipmsg import SipMessage, parse_auth_params


HASHCAT_MODE = 11400
_MD5_HEX = re.compile(r"^[0-9a-fA-F]{32}$")
_SIP_URI = re.compile(r"^(sips?):(.+)$", re.IGNORECASE)
_FIELD_SEPARATOR = "*"


@dataclass
class DigestRecord:
    """One captured Digest challenge/response suitable for mode 11400."""

    dialog_index: int
    call_id: str
    method: str
    username: str
    realm: str
    uri: str
    nonce: str
    cnonce: str
    nc: str
    qop: str
    algorithm: str
    response: str
    opaque: str
    status: int | None
    status_reason: str
    confirmed: bool
    supported: bool
    reason: str
    server: str
    client: str
    request_index: int
    response_index: int | None
    header: str
    raw_authorization: str

    @property
    def status_text(self) -> str:
        if self.status is None:
            return "no response"
        reason = f" {self.status_reason}" if self.status_reason else ""
        return f"{self.status}{reason}".strip()

    def to_dict(self) -> dict[str, object]:
        return {
            "dialog": self.dialog_index,
            "call_id": self.call_id,
            "method": self.method,
            "username": self.username,
            "realm": self.realm,
            "uri": self.uri,
            "nonce": self.nonce,
            "cnonce": self.cnonce,
            "nc": self.nc,
            "qop": self.qop,
            "algorithm": self.algorithm,
            "response": self.response,
            "opaque": self.opaque,
            "status": self.status,
            "status_text": self.status_text,
            "confirmed": self.confirmed,
            "supported": self.supported,
            "reason": self.reason,
            "server": self.server,
            "client": self.client,
            "request_index": self.request_index,
            "response_index": self.response_index,
            "header": self.header,
        }


def _final_response(messages: list[SipMessage],
                     request: SipMessage) -> SipMessage | None:
    """Find the final response that belongs to ``request``.

    The matching key is Call-ID + CSeq number + CSeq method, which is how SIP
    transactions are identified.  A 2xx response is preferred; when it is
    absent the first later final response (>= 200) is returned so the caller can
    still report why the exchange was not confirmed.
    """
    call_id = request.call_id
    cseq = request.cseq_num
    method = (request.method or request.cseq_method or "").upper()
    if not call_id or cseq is None or not method:
        return None
    candidates: list[tuple[int, int, SipMessage]] = []
    for position, msg in enumerate(messages):
        if not msg.is_response or msg.call_id != call_id:
            continue
        if msg.cseq_num != cseq:
            continue
        if (msg.cseq_method or "").upper() != method:
            continue
        if msg.timestamp and request.timestamp and msg.timestamp < request.timestamp:
            continue
        candidates.append((msg.status_code or 0, position, msg))
    if not candidates:
        return None
    for code, _position, msg in candidates:
        if 200 <= code < 300:
            return msg
    for code, _position, msg in candidates:
        if code >= 200:
            return msg
    return None


def _normalize_algorithm(value: str | None) -> str:
    algorithm = (value or "MD5").strip()
    suffix = "-SESS" if algorithm.upper().endswith("-SESS") else ""
    base = algorithm[:-len(suffix)] if suffix else algorithm
    if base.upper() == "MD5":
        return "MD5" + ("-sess" if suffix else "")
    return algorithm


def _split_digest_uri(uri: str) -> tuple[str, str, str]:
    """Split ``sip:user@host`` into Hashcat's URI prefix/resource/suffix.

    Hashcat reconstructs the digest URI as ``prefix:resource:suffix``.  If the
    URI does not use a SIP scheme, the whole value is kept as the resource,
    which still produces the same HA2 digest.
    """
    match = _SIP_URI.fullmatch(uri)
    if match:
        # Keep the captured prefix verbatim: the Digest URI is hashed exactly
        # as it appeared in the Authorization header.
        return match.group(1), match.group(2), ""
    return "", uri, ""


def _clean_field(value: object) -> str:
    return ("" if value is None else str(value)).replace("\r", "").replace("\n", "")


def _build_record(state: CaptureState, dialog: SipDialog | None,
                  request: SipMessage, response: SipMessage | None,
                  params: dict[str, str], raw: str, header: str,
                  confirmed: bool) -> DigestRecord:
    method = (request.method or request.cseq_method or "").upper()
    uri = params.get("uri") or request.uri or ""
    username = params.get("username", "")
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    cnonce = params.get("cnonce", "")
    nc = params.get("nc", "")
    qop = (params.get("qop") or "").lower()
    algorithm = _normalize_algorithm(params.get("algorithm"))
    response_value = params.get("response", "")
    opaque = params.get("opaque", "")
    status = response.status_code if response else None

    dialog = dialog or state.dialogs.get(request.call_id or "")
    supported = True
    reason = ""

    required = {
        "username": username,
        "realm": realm,
        "nonce": nonce,
        "uri": uri,
        "response": response_value,
        "method": method,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        supported = False
        reason = "missing " + ", ".join(missing)
    elif not _MD5_HEX.fullmatch(response_value):
        supported = False
        reason = "response is not a 32-character MD5 hex value"
    elif algorithm not in ("MD5", "MD5-sess"):
        supported = False
        reason = f"algorithm {algorithm or '-'} is not supported by mode 11400"
    elif qop not in ("", "auth"):
        supported = False
        reason = (f"qop={qop} is not supported by mode 11400 "
                  "(only qop=auth or no qop)")
    elif qop == "auth" and (not nc or not cnonce):
        supported = False
        reason = "qop=auth requires both nc and cnonce"
    elif str(params.get("userhash", "")).lower() == "true":
        supported = False
        reason = "userhash=true changes the username field and is not supported"
    prefix, resource, suffix = _split_digest_uri(uri)
    if supported and _FIELD_SEPARATOR in "".join((
            username, realm, method, prefix, resource, suffix, nonce,
            cnonce, nc, qop, algorithm, response_value)):
        supported = False
        reason = "a Digest field contains '*' (the Hashcat field separator)"

    if supported:
        # Mirror the length limits from hashcat's module_11400 tokenizer so
        # that every emitted line is accepted by the parser.
        limits = (
            ("username", username, 116),
            ("realm", realm, 116),
            ("method", method, 246),
            ("URI prefix", prefix, 245),
            ("URI resource", resource, 246),
            ("URI suffix", suffix, 245),
            ("nonce", nonce, 245),
            ("cnonce", cnonce, 1024),
            ("nonce count", nc, 1024),
            ("qop", qop, 1024),
        )
        too_long = [name for name, value, limit in limits if len(value) > limit]
        if too_long:
            supported = False
            reason = "field exceeds Hashcat's length limit: " + ", ".join(too_long)
        elif len(f"{username}:{realm}") > 119:
            supported = False
            reason = "username and realm exceed Hashcat's 119-byte salt limit"

    return DigestRecord(
        dialog_index=dialog.index if dialog else 0,
        call_id=request.call_id or "",
        method=method,
        username=username,
        realm=realm,
        uri=uri,
        nonce=nonce,
        cnonce=cnonce,
        nc=nc,
        qop=qop,
        algorithm=algorithm,
        response=response_value,
        opaque=opaque,
        status=status,
        status_reason=(response.reason if response else ""),
        confirmed=confirmed,
        supported=supported,
        reason=reason,
        server=request.dst or (response.src if response else ""),
        client=request.src or (response.dst if response else ""),
        request_index=request.index,
        response_index=response.index if response else None,
        header=header,
        raw_authorization=raw,
    )


def collect_digest_records(state: CaptureState, *, dialog: SipDialog | None = None,
                           include_unconfirmed: bool = False) -> list[DigestRecord]:
    """Return captured Digest records, confirmed by a 2xx response by default."""
    state.finalize()
    messages = state.messages if dialog is None else dialog.messages
    records: list[DigestRecord] = []
    seen: set[tuple[str, int | None, str, str]] = set()
    for request in messages:
        if not request.is_request:
            continue
        raw = request.get("Authorization")
        header = "Authorization"
        if not raw:
            raw = request.get("Proxy-Authorization")
            header = "Proxy-Authorization"
        if not raw:
            continue
        response = _final_response(messages, request)
        confirmed = bool(response and 200 <= (response.status_code or 0) < 300)
        if not confirmed and not include_unconfirmed:
            continue
        params = parse_auth_params(raw)
        record = _build_record(state, dialog, request, response, params, raw,
                               header, confirmed)
        # Retransmissions repeat the same transaction and Authorization value.
        key = (record.call_id, request.cseq_num, record.method, record.response)
        if key in seen:
            continue
        seen.add(key)
        records.append(record)
    records.sort(key=lambda item: (item.dialog_index, item.request_index))
    return records


def hashcat_line(record: DigestRecord) -> str:
    """Render one record as a Hashcat mode 11400 line."""
    if not record.supported:
        raise ValueError(record.reason or "unsupported Digest record")
    prefix, resource, suffix = _split_digest_uri(record.uri)
    fields = [
        record.server,
        record.client,
        record.username,
        record.realm,
        record.method,
        prefix,
        resource,
        suffix,
        record.nonce,
        record.cnonce,
        record.nc,
        record.qop,
        record.algorithm,
        record.response,
    ]
    return "$sip$*" + _FIELD_SEPARATOR.join(_clean_field(field) for field in fields)


def hashcat_lines(records: list[DigestRecord]) -> list[str]:
    return [hashcat_line(record) for record in records if record.supported]
