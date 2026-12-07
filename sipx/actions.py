"""High-level SIP actions: OPTIONS, REGISTER, INVITE, BYE, CANCEL, MESSAGE, REFER.

All functions are lab helpers.  They build standards-shaped SIP requests, handle
Digest challenges when credentials are supplied, and return a ``SendResult``
that the CLI can print and optionally save as a pcap.
"""

from __future__ import annotations

import select
import secrets
import socket
import time
from pathlib import Path
from dataclasses import dataclass, field
from typing import Callable, Sequence

from .dialogs import SipDialog
from .rtp import (
    RtpPacket,
    RtpStream,
    build_rtp_packet,
    dtmf_frames,
    parse_rtp,
    silence_payload,
    stream_frames,
    tone_payloads,
    wav_payloads,
)
from .sipmsg import (
    DigestChallenge,
    SipMessage,
    build_request,
    build_response,
    build_sdp,
    digest_authorization,
    new_branch,
    new_call_id,
    new_tag,
    parse_challenges,
    parse_name_addr,
    parse_sip,
    parse_uri,
)


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class Credentials:
    username: str
    password: str
    realm: str | None = None

    def __repr__(self) -> str:  # never leak the password in logs
        return f"Credentials(username={self.username!r}, password='***')"


@dataclass
class SendResult:
    method: str
    request: str
    responses: list[SipMessage] = field(default_factory=list)
    sent: list[tuple[float, str, str, int, int, bytes]] = field(default_factory=list)
    ok: bool = False
    note: str = ""
    extra: dict[str, object] = field(default_factory=dict)
    challenge: DigestChallenge | None = None
    authenticated: bool = False

    @property
    def final(self) -> SipMessage | None:
        for msg in reversed(self.responses):
            if msg.is_response and (msg.status_code or 0) >= 200:
                return msg
        return None

    @property
    def final_line(self) -> str:
        final = self.final
        if final is None:
            return "timeout"
        return final.summary()

    def provisional(self) -> list[str]:
        return [m.summary() for m in self.responses
                if m.is_response and (m.status_code or 0) < 200]


@dataclass
class CallResult(SendResult):
    call_id: str = ""
    rtp_sent: int = 0
    rtp_received: int = 0
    remote_media: str = ""
    user_agent: str = "SIPX/1.0"

    @property
    def final(self) -> SipMessage | None:
        """Final response to this request, not an earlier Digest or BYE transaction."""
        request = parse_sip(self.request)
        if request is None:
            return None
        return last_final([
            msg for msg in self.responses
            if msg.is_response and msg.cseq_method == request.cseq_method
            and msg.cseq_num == request.cseq_num
        ])


@dataclass
class RtpSendResult:
    target: str
    source: str
    packets: int = 0
    payload_bytes: int = 0
    duration: float = 0.0
    ssrc: int = 0
    dry_run: bool = False
    note: str = ""
    sent: list[tuple[float, str, str, int, int, bytes]] = field(default_factory=list)


def _continued_rtp_position(reference: RtpPacket, now: float,
                            interval: float) -> tuple[int, int]:
    """Estimate the next RTP position from a timestamped captured packet."""
    if reference.arrived_at <= 0 or interval <= 0:
        raise ValueError("A timestamped RTP packet and positive interval are required")
    elapsed = max(0.0, now - reference.arrived_at)
    steps = max(1, round(elapsed / interval))
    return ((reference.sequence + steps) & 0xFFFF,
            (reference.timestamp + 160 * steps) & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------

class SipClient:
    """A tiny UDP SIP client with a transaction receive loop."""

    def __init__(self, host: str, port: int = 5060, *, bind_ip: str = "0.0.0.0",
                 bind_port: int = 0, timeout: float = 6.0, verbose: bool = False,
                 on_message: Callable[[str, SipMessage], None] | None = None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.verbose = verbose
        self.on_message = on_message
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_ip, bind_port))
        self.sock.connect((host, port))
        self.local_ip, self.local_port = self.sock.getsockname()
        self.sent: list[tuple[float, str, str, int, int, bytes]] = []
        self.closed = False

    def close(self) -> None:
        if not self.closed:
            try:
                self.sock.close()
            finally:
                self.closed = True

    def __enter__(self) -> "SipClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _notify(self, direction: str, data: bytes, *, src: str, dst: str,
                src_port: int, dst_port: int, timestamp: float) -> None:
        if self.on_message is None:
            return
        msg = parse_sip(data, src=src, dst=dst, src_port=src_port,
                        dst_port=dst_port, timestamp=timestamp)
        if msg is not None:
            self.on_message(direction, msg)

    def send_only(self, text: str) -> None:
        data = text.encode("utf-8")
        self.sock.send(data)
        sent_at = time.time()
        self.sent.append((sent_at, self.local_ip, self.host,
                          self.local_port, self.port, data))
        self._notify("sent", data, src=self.local_ip, dst=self.host,
                     src_port=self.local_port, dst_port=self.port,
                     timestamp=sent_at)
        if self.verbose:
            first = text.split("\r\n", 1)[0]
            print(f"  -> {first}")

    def send_to(self, text: str, addr: tuple[str, int]) -> None:
        """Send a message to an explicit peer (for responses to BYE)."""
        data = text.encode("utf-8")
        try:
            self.sock.sendto(data, addr)
        except OSError:
            # A connected UDP socket on Windows can reject a different peer.
            # The direct-phone flow normally uses the same address; fall back
            # to the connected peer instead of dropping the SIP response.
            self.sock.send(data)
        sent_at = time.time()
        self.sent.append((sent_at, self.local_ip, addr[0],
                          self.local_port, addr[1], data))
        self._notify("sent", data, src=self.local_ip, dst=addr[0],
                     src_port=self.local_port, dst_port=addr[1],
                     timestamp=sent_at)
        if self.verbose:
            first = text.split("\r\n", 1)[0]
            print(f"  -> {first}")

    def recv_one(self, timeout: float) -> SipMessage | None:
        self.sock.settimeout(max(0.05, timeout))
        try:
            data, addr = self.sock.recvfrom(65535)
        except socket.timeout:
            return None
        except OSError:
            return None
        received_at = time.time()
        msg = parse_sip(data, src=addr[0], dst=self.local_ip,
                        src_port=addr[1], dst_port=self.local_port,
                        timestamp=received_at)
        if msg is not None:
            self._notify("received", data, src=addr[0], dst=self.local_ip,
                         src_port=addr[1], dst_port=self.local_port,
                         timestamp=received_at)
        if msg and self.verbose:
            print(f"  <- {msg.summary()}")
        return msg

    def transact(self, text: str, *, call_id: str | None = None,
                 method: str | None = None, timeout: float | None = None,
                 stop_on_final: bool = True,
                 stop_on_status: set[int] | None = None) -> list[SipMessage]:
        """Send one request and collect responses for the same transaction."""
        self.send_only(text)
        timeout = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + timeout
        responses: list[SipMessage] = []
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            msg = self.recv_one(remaining)
            if msg is None:
                break
            if not msg.is_response:
                # A stray request (e.g. immediate BYE) is not part of this
                # transaction; keep it for the caller via ``extra``.
                responses.append(msg)
                continue
            if call_id and msg.call_id and msg.call_id != call_id:
                continue
            if method and msg.cseq_method and msg.cseq_method != method:
                continue
            responses.append(msg)
            code = msg.status_code or 0
            if stop_on_final and code >= 200:
                break
            if stop_on_status and code in stop_on_status:
                break
        return responses

    def drain(self, timeout: float, *, call_id: str | None = None) -> list[SipMessage]:
        deadline = time.monotonic() + timeout
        result: list[SipMessage] = []
        while time.monotonic() < deadline:
            msg = self.recv_one(max(0.05, deadline - time.monotonic()))
            if msg is None:
                continue
            if call_id and msg.call_id and msg.call_id != call_id:
                continue
            result.append(msg)
        return result


def first_final(responses: Sequence[SipMessage]) -> SipMessage | None:
    for msg in responses:
        if msg.is_response and (msg.status_code or 0) >= 200:
            return msg
    return None


def last_final(responses: Sequence[SipMessage]) -> SipMessage | None:
    """Last final response — use after a Digest challenge/retry pair."""
    for msg in reversed(responses):
        if msg.is_response and (msg.status_code or 0) >= 200:
            return msg
    return None


def response_lines(responses: Sequence[SipMessage]) -> list[str]:
    return [m.summary() for m in responses if m.is_response]


# ---------------------------------------------------------------------------
# Header / target helpers
# ---------------------------------------------------------------------------

def _name_addr(uri: str, display: str | None = None) -> str:
    if display:
        escaped = display.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}" <{uri}>'
    return f"<{uri}>"


def pai_header(value: str | None, *, domain: str, display: str | None = None) -> str | None:
    if not value:
        return None
    value = value.strip()
    if "<" in value and ">" in value:
        return "P-Asserted-Identity: " + value
    if value.lower().startswith(("sip:", "sips:", "tel:")):
        uri = value
    else:
        uri = f"sip:{value}@{domain}"
    return "P-Asserted-Identity: " + _name_addr(uri, display)


def rpid_header(value: str | None, *, domain: str, display: str | None = None) -> str | None:
    if not value:
        return None
    if "<" in value and ">" in value:
        return "Remote-Party-ID: " + value + ';party=calling;screen=yes;privacy=off'
    uri = value if value.lower().startswith(("sip:", "sips:", "tel:")) else f"sip:{value}@{domain}"
    return "Remote-Party-ID: " + _name_addr(uri, display) + ";party=calling;screen=yes;privacy=off"


def normalize_user(value: str, domain: str) -> str:
    value = value.strip()
    if value.lower().startswith(("sip:", "sips:", "tel:")):
        return value
    return f"sip:{value}@{domain}"


def host_from_uri(value: str | None) -> str | None:
    if not value:
        return None
    parsed = parse_uri(value)
    return parsed.host or None


def dialog_pbx_host(dialog: SipDialog, fallback: str) -> str:
    for uri in dialog.request_uris:
        host = host_from_uri(uri)
        if host:
            return host
    for msg in dialog.messages:
        if msg.is_request and msg.uri:
            host = host_from_uri(msg.uri)
            if host:
                return host
    return fallback


def dialog_target(dialog: SipDialog, args, *, role: str | None = None,
                  fallback_host: str = "127.0.0.1", fallback_port: int = 5060
                  ) -> tuple[str, int, str, str]:
    """Return ``(host, port, request_uri, description)`` for an in-dialog request."""
    pbx = dialog_pbx_host(dialog, fallback_host)
    sender = dialog.party_for_role(role) if role else dialog.caller
    receiver = dialog.other_party(role) if role else dialog.callee
    if getattr(args, "ruri", None):
        ruri = args.ruri
        parsed = parse_uri(ruri)
        host = getattr(args, "host", None) or parsed.host or pbx
        port = int(getattr(args, "port", 0) or parsed.port or 5060)
        return host, port, ruri, "explicit"
    if getattr(args, "peer", False):
        contact = receiver.contact or receiver.uri
        parsed = parse_uri(contact)
        host = getattr(args, "host", None) or parsed.host or pbx
        port = int(getattr(args, "port", 0) or parsed.port or 5060)
        return host, port, contact, "peer"
    host = getattr(args, "host", None) or pbx
    port = int(getattr(args, "port", 0) or 5060)
    target_user = receiver.user or receiver.uri or pbx
    ruri = f"sip:{target_user}@{host}"
    return host, port, ruri, "pbx"


def add_common_headers(args) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for item in getattr(args, "header", None) or []:
        if ":" in item:
            name, value = item.split(":", 1)
            headers.append((name.strip(), value.strip()))
    if getattr(args, "pai", None):
        value = args.pai
        domain = getattr(args, "domain", None) or ""
        header = pai_header(value, domain=domain, display=getattr(args, "pai_display", None))
        if header:
            name, val = header.split(":", 1)
            headers.append((name, val.strip()))
    if getattr(args, "rpid", None):
        value = args.rpid
        domain = getattr(args, "domain", None) or ""
        header = rpid_header(value, domain=domain, display=getattr(args, "pai_display", None))
        if header:
            name, val = header.split(":", 1)
            headers.append((name, val.strip()))
    if getattr(args, "privacy", None):
        headers.append(("Privacy", args.privacy))
    return headers


def user_agent(args) -> str:
    return getattr(args, "user_agent", None) or "SIPX/1.0"


# ---------------------------------------------------------------------------
# Generic request with Digest retry
# ---------------------------------------------------------------------------

Builder = Callable[[int, str | None, str | None], str]


def transact_with_auth(
    client: SipClient,
    builder: Builder,
    *,
    method: str,
    uri: str,
    credentials: Credentials | None,
    body: bytes = b"",
    timeout: float | None = None,
    stop_on_status: set[int] | None = None,
    send_ack_on_challenge: Callable[[SipMessage, SipMessage], None] | None = None,
) -> tuple[str, list[SipMessage], bool, DigestChallenge | None]:
    """Run an initial request and retry once with Digest credentials.

    ``builder(cseq, header_name, header_value)`` returns the complete request.
    Returns ``(last_request, responses, authenticated, challenge)``.
    """
    text = builder(1, None, None)
    responses = client.transact(text, method=method, timeout=timeout,
                                stop_on_status=stop_on_status)
    final = last_final(responses)
    if final is None or final.status_code not in (401, 407) or credentials is None:
        challenge, _ = parse_challenges(responses)
        return text, responses, False, challenge

    challenge, proxy = parse_challenges(responses)
    if challenge is None:
        return text, responses, False, None
    if send_ack_on_challenge and final.status_code in (401, 407):
        # ACK the failed INVITE transaction before retrying with credentials.
        original = parse_sip(text)
        if original is not None:
            send_ack_on_challenge(original, final)
    header_name = "Proxy-Authorization" if proxy else "Authorization"
    value = digest_authorization(challenge, method, uri, credentials.username,
                                 credentials.password, body=body)
    text2 = builder(2, header_name, value)
    responses2 = client.transact(text2, method=method, timeout=timeout,
                                 stop_on_status=stop_on_status)
    return text2, responses + responses2, True, challenge


# ---------------------------------------------------------------------------
# OPTIONS
# ---------------------------------------------------------------------------

def send_options(*, host: str, port: int = 5060, user: str = "sipx",
                 domain: str | None = None, credentials: Credentials | None = None,
                 pai: str | None = None, pai_display: str | None = None,
                 user_agent_value: str = "SIPX/1.0",
                 timeout: float = 5.0, extra_headers: Sequence[tuple[str, str]] | None = None,
                 dry_run: bool = False) -> SendResult:
    domain = domain or host
    uri = f"sip:{host}"
    call_id = new_call_id("sipx")
    from_tag = new_tag()
    headers = list(extra_headers or [])
    if pai:
        header = pai_header(pai, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))

    with SipClient(host, port, timeout=timeout) as client:
        def local_builder(cseq, auth_name, auth_value):
            params = dict(
                method="OPTIONS", uri=uri, from_uri=f"sip:{user}@{domain}",
                to_uri=f"sip:{user}@{domain}", call_id=call_id, cseq=cseq,
                via_host=client.local_ip, via_port=client.local_port,
                from_tag=from_tag, contact=f"sip:{user}@{client.local_ip}:{client.local_port}",
                user_agent=user_agent_value, headers=headers,
            )
            if auth_name == "Authorization":
                params["authorization"] = auth_value
            elif auth_name == "Proxy-Authorization":
                params["proxy_authorization"] = auth_value
            return build_request(**params)

        # Patch the builder into the generic helper by using a local closure.
        text = local_builder(1, None, None)
        if dry_run:
            return SendResult(method="OPTIONS", request=text, ok=True, note="dry-run")
        responses = client.transact(text, method="OPTIONS", timeout=timeout)
        final = last_final(responses)
        authenticated = False
        challenge = None
        if final and final.status_code in (401, 407) and credentials:
            challenge, proxy = parse_challenges(responses)
            if challenge:
                value = digest_authorization(challenge, "OPTIONS", uri,
                                             credentials.username, credentials.password)
                text2 = local_builder(2, "Proxy-Authorization" if proxy else "Authorization",
                                      value)
                responses += client.transact(text2, method="OPTIONS", timeout=timeout)
                text = text2
                authenticated = True
        final = last_final(responses)
        return SendResult(method="OPTIONS", request=text, responses=responses,
                          sent=client.sent, ok=bool(final and final.status_code < 300),
                          challenge=challenge, authenticated=authenticated)


# ---------------------------------------------------------------------------
# REGISTER
# ---------------------------------------------------------------------------

def send_register(*, host: str, port: int = 5060, user: str = "sipx",
                  domain: str | None = None, password: str | None = None,
                  credentials: Credentials | None = None, expires: int = 120,
                  contact: str | None = None, pai: str | None = None,
                  pai_display: str | None = None,
                  timeout: float = 6.0, user_agent_value: str = "SIPX/1.0",
                  extra_headers: Sequence[tuple[str, str]] | None = None,
                  dry_run: bool = False) -> SendResult:
    domain = domain or host
    if credentials is None and password is not None:
        credentials = Credentials(username=user, password=password)
    uri = f"sip:{domain}"
    call_id = new_call_id("sipx-reg")
    from_tag = new_tag()
    headers = list(extra_headers or [])
    headers.append(("Expires", str(expires)))
    if pai:
        header = pai_header(pai, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))

    with SipClient(host, port, timeout=timeout) as client:
        contact_uri = contact or f"sip:{user}@{client.local_ip}:{client.local_port}"

        def builder(cseq, auth_name, auth_value):
            params = dict(
                method="REGISTER", uri=uri, from_uri=f"sip:{user}@{domain}",
                to_uri=f"sip:{user}@{domain}", call_id=call_id, cseq=cseq,
                via_host=client.local_ip, via_port=client.local_port,
                from_tag=from_tag, contact=contact_uri,
                user_agent=user_agent_value, headers=headers,
            )
            if auth_name == "Authorization":
                params["authorization"] = auth_value
            elif auth_name == "Proxy-Authorization":
                params["proxy_authorization"] = auth_value
            return build_request(**params)

        if dry_run:
            return SendResult(
                method="REGISTER", request=builder(1, None, None), ok=True,
                note="dry-run", extra={"contact": contact_uri, "expires": expires},
            )

        text, responses, authenticated, challenge = transact_with_auth(
            client, builder, method="REGISTER", uri=uri,
            credentials=credentials, timeout=timeout)
        final = last_final(responses)
        return SendResult(method="REGISTER", request=text, responses=responses,
                          sent=client.sent, ok=bool(final and final.status_code < 300),
                          authenticated=authenticated, challenge=challenge,
                          extra={"contact": contact_uri, "expires": expires})


# ---------------------------------------------------------------------------
# INVITE and call lifecycle
# ---------------------------------------------------------------------------

def _build_invite_ack(original_text: str, challenge_response: SipMessage,
                      *, via_host: str, via_port: int, user_agent_value: str) -> str | None:
    original = parse_sip(original_text)
    if original is None:
        return None
    cseq = original.cseq_num or 1
    to_tag = challenge_response.to_tag
    return build_request(
        "ACK", original.uri or "", from_uri=original.from_uri,
        to_uri=original.to_uri, call_id=original.call_id or "",
        cseq=cseq, via_host=via_host, via_port=via_port,
        branch=original.branch, from_tag=original.from_tag, to_tag=to_tag,
        from_display=original.from_addr.display, to_display=original.to_addr.display,
        contact=original.contact_uri, user_agent=user_agent_value,
    )


def _build_ack_for_2xx(original_text: str, ok_response: SipMessage, *,
                       via_host: str, via_port: int, user_agent_value: str) -> str | None:
    original = parse_sip(original_text)
    if original is None:
        return None
    return build_request(
        "ACK", original.uri or "", from_uri=original.from_uri,
        to_uri=original.to_uri, call_id=original.call_id or "",
        cseq=original.cseq_num or 1, via_host=via_host, via_port=via_port,
        branch=new_branch(), from_tag=original.from_tag,
        to_tag=ok_response.to_tag, from_display=original.from_addr.display,
        to_display=ok_response.to_addr.display, contact=original.contact_uri,
        user_agent=user_agent_value,
    )


def _build_in_dialog(client: SipClient, dialog: SipDialog, role: str, method: str,
                     *, ruri: str, cseq: int, body: bytes | str = b"",
                     content_type: str | None = None,
                     extra_headers: Sequence[tuple[str, str]] | None = None,
                     user_agent_value: str = "SIPX/1.0",
                     auth_name: str | None = None, auth_value: str | None = None,
                     branch: str | None = None,
                     to_tag_override: str | None = None) -> str:
    sender = dialog.party_for_role(role)
    receiver = dialog.other_party(role)
    headers = list(extra_headers or [])
    params = dict(
        method=method, uri=ruri, from_uri=sender.uri, to_uri=receiver.uri,
        call_id=dialog.call_id, cseq=cseq, via_host=client.local_ip,
        via_port=client.local_port, branch=branch or new_branch(),
        from_tag=sender.tag, to_tag=to_tag_override or receiver.tag,
        from_display=sender.display, to_display=receiver.display,
        contact=f"sip:{sender.user or 'sipx'}@{client.local_ip}:{client.local_port}",
        headers=headers, body=body, content_type=content_type,
        user_agent=user_agent_value,
    )
    if auth_name == "Authorization":
        params["authorization"] = auth_value
    elif auth_name == "Proxy-Authorization":
        params["proxy_authorization"] = auth_value
    return build_request(**params)


def place_call(*, host: str, port: int = 5060, ext: str, from_user: str = "sipx",
               domain: str | None = None, credentials: Credentials | None = None,
               from_display: str | None = None, pai: str | None = None,
               pai_display: str | None = None,
               rpid: str | None = None, duration: float = 0.0,
               cancel_after: float | None = None, cancel_drain: float = 3.0,
               use_sdp: bool = True,
               payload_type: int = 0, timeout: float = 8.0,
               user_agent_value: str = "SIPX/1.0",
               extra_headers: Sequence[tuple[str, str]] | None = None,
               record_path: str | None = None,
               rtp_wav: str | None = None, rtp_tone: float | None = None,
               dtmf: str | None = None, rtp_loop: bool = False,
               rtp_stream: RtpStream | None = None,
               on_media: Callable[[str, int], None] | None = None,
               on_message: Callable[[str, SipMessage], None] | None = None,
               on_server_bye: Callable[
                   ["SipClient", SipMessage, list[SipMessage]], None
               ] | None = None,
               dry_run: bool = False) -> CallResult:
    domain = domain or host
    if rtp_wav and not Path(rtp_wav).exists():
        raise ValueError(f"WAV file does not exist: {rtp_wav}")
    if rtp_wav and rtp_tone is not None:
        raise ValueError("Use either --rtp-wav or --rtp-tone, not both")
    if rtp_stream is not None and (rtp_wav or rtp_tone is not None):
        raise ValueError("Use either --rtp-stream or --rtp-wav/--rtp-tone")
    if rtp_stream is not None and (
            rtp_stream.primary_payload_type in (0, 8)):
        # Replay captured payloads with the codec they were captured in.
        if payload_type == 0:
            payload_type = rtp_stream.primary_payload_type
    if rtp_tone is not None and not 20 <= rtp_tone <= 20000:
        raise ValueError("Tone frequency must be between 20 and 20000 Hz")
    if dtmf is not None and not any(ch in "0123456789*#ABCD"
                                    for ch in dtmf.upper()):
        raise ValueError("DTMF string contains no valid digits")
    uri = f"sip:{ext}@{host}"
    call_id = new_call_id("sipx-call")
    from_tag = new_tag()
    headers = list(extra_headers or [])
    if pai:
        header = pai_header(pai, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))
    if rpid:
        header = rpid_header(rpid, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))

    client = SipClient(host, port, timeout=timeout, verbose=False,
                       on_message=on_message)
    rtp_sock: socket.socket | None = None
    rtp_port = 0
    if use_sdp:
        rtp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rtp_sock.bind((client.local_ip, 0))
        rtp_sock.setblocking(False)
        rtp_port = rtp_sock.getsockname()[1]
    custom_media = bool(rtp_wav or rtp_tone is not None or dtmf
                        or rtp_stream is not None)
    sdp_payloads = (payload_type,) if (custom_media or payload_type != 0) else (0, 8)
    sdp_text = build_sdp(client.local_ip, rtp_port, user=from_user,
                         session="SIPX lab", payloads=sdp_payloads,
                         telephone_event=101 if (dtmf or rtp_stream) else None
                         ) if use_sdp else ""
    body = sdp_text.encode("utf-8")
    from_uri = normalize_user(from_user, domain)
    contact_user = parse_uri(from_uri).user or from_user
    contact = f"sip:{contact_user}@{client.local_ip}:{client.local_port}"

    def builder(cseq, auth_name, auth_value, branch=None):
        params = dict(
            method="INVITE", uri=uri, from_uri=from_uri,
            to_uri=f"sip:{ext}@{host}", call_id=call_id, cseq=cseq,
            via_host=client.local_ip, via_port=client.local_port,
            branch=branch or new_branch(), from_tag=from_tag,
            from_display=from_display, contact=contact,
            user_agent=user_agent_value, headers=headers,
            body=body if use_sdp else b"",
            content_type="application/sdp" if use_sdp else None,
        )
        if auth_name == "Authorization":
            params["authorization"] = auth_value
        elif auth_name == "Proxy-Authorization":
            params["proxy_authorization"] = auth_value
        return build_request(**params)

    first_text = builder(1, None, None)
    if dry_run:
        client.close()
        if rtp_sock:
            rtp_sock.close()
        return CallResult(method="INVITE", request=first_text, ok=True,
                          note="dry-run", call_id=call_id)

    try:
        # With --cancel-after, wait up to N seconds for a final 200 OK while
        # provisional responses keep arriving, then cancel the pending INVITE.
        cancel_deadline = (time.monotonic() + cancel_after
                           if cancel_after is not None else None)

        def invite_timeout() -> float:
            if cancel_deadline is None:
                return timeout
            return max(0.05, cancel_deadline - time.monotonic())

        transaction = client.transact(first_text, method="INVITE",
                                      timeout=invite_timeout())
        responses = list(transaction)
        final = last_final(transaction)
        auth_text = first_text
        authenticated = False
        challenge = None
        if final and final.status_code in (401, 407) and credentials:
            challenge, proxy = parse_challenges(responses)
            if challenge:
                ack = _build_invite_ack(first_text, final, via_host=client.local_ip,
                                        via_port=client.local_port,
                                        user_agent_value=user_agent_value)
                if ack:
                    client.send_only(ack)
                value = digest_authorization(challenge, "INVITE", uri,
                                             credentials.username,
                                             credentials.password, body=body)
                auth_text = builder(2, "Proxy-Authorization" if proxy else "Authorization",
                                    value)
                transaction = client.transact(auth_text, method="INVITE",
                                              timeout=invite_timeout())
                responses += transaction
                authenticated = True
        # Only the last INVITE transaction decides whether the call is up:
        # a 401 from the unauthenticated attempt must not mask a 180/200.
        final = last_final(transaction)

        # If the caller asked to cancel and the INVITE is still pending, send CANCEL
        # using the last INVITE transaction's branch and CSeq.
        if cancel_after is not None and (final is None or final.status_code < 200):
            if (final is not None and final.status_code in (401, 407)
                    and not authenticated):
                return CallResult(method="INVITE", request=auth_text,
                                  responses=responses, sent=client.sent, ok=False,
                                  note="authentication challenge; CANCEL not sent",
                                  challenge=challenge, call_id=call_id,
                                  user_agent=user_agent_value)
            cancel_source = parse_sip(auth_text)
            provisional_seen = any(
                msg.is_response and msg.cseq_method == "INVITE"
                and msg.cseq_num == (cancel_source.cseq_num if cancel_source else None)
                and 100 <= (msg.status_code or 0) < 200
                for msg in transaction
            )
            if not provisional_seen:
                return CallResult(method="INVITE", request=auth_text,
                                  responses=responses, sent=client.sent, ok=False,
                                  note="no provisional or final response; CANCEL not sent",
                                  challenge=challenge, authenticated=authenticated,
                                  call_id=call_id, user_agent=user_agent_value,
                                  extra=({"record_error": "No 200 OK; RTP recording did not start."}
                                         if record_path else {}))
            if cancel_source is not None:
                # CANCEL must copy the original INVITE's To, without a tag
                # added later by a provisional response.
                cancel_text = build_request(
                    "CANCEL", cancel_source.uri or uri,
                    from_uri=cancel_source.from_uri, to_uri=cancel_source.to_uri,
                    call_id=cancel_source.call_id or call_id,
                    cseq=cancel_source.cseq_num or 2,
                    via_host=client.local_ip, via_port=client.local_port,
                    branch=cancel_source.branch, from_tag=cancel_source.from_tag,
                    to_tag=cancel_source.to_tag,
                    from_display=cancel_source.from_addr.display,
                    contact=None, user_agent=user_agent_value,
                )
                client.send_only(cancel_text)
                extra = client.drain(cancel_drain, call_id=call_id)
                responses += extra
                cancel_2xx = any(m.is_response and m.cseq_method == "CANCEL"
                                 and 200 <= (m.status_code or 0) < 300
                                 for m in responses)
                invite_487 = next((m for m in responses
                                   if m.is_response and m.cseq_method == "INVITE"
                                   and m.status_code == 487), None)
                if invite_487 is not None:
                    ack = _build_invite_ack(auth_text, invite_487,
                                            via_host=client.local_ip,
                                            via_port=client.local_port,
                                            user_agent_value=user_agent_value)
                    if ack:
                        client.send_only(ack)
                # Race: the callee may answer just as CANCEL arrives.  Then the
                # 200 OK for INVITE must be ACKed and the call torn down with
                # BYE, otherwise Asterisk keeps a stuck channel.
                invite_200 = None
                for m in responses:
                    if (m.is_response and m.cseq_method == "INVITE"
                            and m.status_code == 200):
                        invite_200 = m
                if invite_200 is not None:
                    ack = _build_ack_for_2xx(auth_text, invite_200,
                                             via_host=client.local_ip,
                                             via_port=client.local_port,
                                             user_agent_value=user_agent_value)
                    if ack:
                        client.send_only(ack)
                    src = parse_sip(auth_text)
                    bye_cseq = ((src.cseq_num if src else None) or 2) + 1
                    bye = build_request(
                        "BYE", uri, from_uri=from_uri,
                        to_uri=f"sip:{ext}@{host}", call_id=call_id,
                        cseq=bye_cseq, via_host=client.local_ip,
                        via_port=client.local_port, branch=new_branch(),
                        from_tag=from_tag, to_tag=invite_200.to_tag,
                        from_display=from_display, contact=contact,
                        headers=headers, user_agent=user_agent_value,
                    )
                    responses += client.transact(bye, method="BYE", timeout=3.0)
                return CallResult(method="CANCEL", request=cancel_text,
                                  responses=responses, sent=client.sent,
                                  ok=cancel_2xx or invite_487 is not None or invite_200 is not None,
                                  note="CANCEL sent while ringing" +
                                       ("; call answered concurrently, BYE sent"
                                        if invite_200 is not None else ""),
                                  challenge=challenge, authenticated=authenticated,
                                  call_id=call_id, user_agent=user_agent_value,
                                  extra=({"record_error": "Call cancelled before media; no WAV written."}
                                         if record_path else {}))

        if final is None:
            return CallResult(method="INVITE", request=auth_text, responses=responses,
                              sent=client.sent, ok=False, note="no final response",
                              challenge=challenge, authenticated=authenticated,
                              call_id=call_id, user_agent=user_agent_value,
                              extra=({"record_error": "No 200 OK; RTP recording did not start."}
                                     if record_path else {}))
        if final.status_code != 200:
            return CallResult(method="INVITE", request=auth_text, responses=responses,
                              sent=client.sent, ok=False,
                              note=f"call failed: {final.summary()}",
                              challenge=challenge, authenticated=authenticated,
                              call_id=call_id, user_agent=user_agent_value,
                              extra=({"record_error": "No 200 OK; RTP recording did not start."}
                                     if record_path else {}))

        # 200 OK: ACK, then exchange media for the requested duration, then BYE.
        ack = _build_ack_for_2xx(auth_text, final, via_host=client.local_ip,
                                 via_port=client.local_port,
                                 user_agent_value=user_agent_value)
        if ack:
            client.send_only(ack)
        sdp = final.sdp
        media = sdp.audio() if sdp else None
        remote_media = ""
        rtp_sent = 0
        rtp_received = 0
        received_packets: list[RtpPacket] = []
        server_bye = False
        media_loop_ran = False

        def handle_server_bye(msg: SipMessage) -> None:
            """Answer a remote BYE or hand it to a caller-supplied handler."""
            nonlocal server_bye
            responses.append(msg)
            server_bye = True
            if on_server_bye is not None:
                on_server_bye(client, msg, responses)
            else:
                client.send_only(build_response(msg))

        if use_sdp and media and media.address and rtp_sock is not None:
            remote_media = f"{media.address}:{media.port}"
            if on_media:
                try:
                    on_media(media.address, media.port)
                except Exception:
                    pass
            negotiated_pt = payload_type
            if media.payload_types and negotiated_pt not in media.payload_types:
                for candidate in (0, 8):
                    if candidate in media.payload_types:
                        negotiated_pt = candidate
                        break
            telephone_pt = 101
            for payload_id, codec_name in media.rtpmap.items():
                if codec_name.lower().startswith("telephone-event"):
                    telephone_pt = payload_id
                    break

            media_duration = duration
            if media_duration <= 0 and (rtp_wav or rtp_tone is not None
                                        or dtmf or rtp_stream is not None):
                media_duration = 2.0
            media_frames: list[tuple[int, bytes, bool]] = []
            if dtmf:
                media_frames.extend(
                    (telephone_pt, payload, marker)
                    for payload, marker in dtmf_frames(
                        dtmf, payload_type=telephone_pt)
                )
            if rtp_stream is not None:
                media_frames.extend(stream_frames(rtp_stream))
            elif rtp_wav:
                media_frames.extend(
                    (negotiated_pt, payload, index == 0)
                    for index, payload in enumerate(
                        wav_payloads(rtp_wav, negotiated_pt))
                )
            elif rtp_tone is not None:
                tone_seconds = media_duration if media_duration > 0 else 2.0
                media_frames.extend(
                    (negotiated_pt, payload, index == 0)
                    for index, payload in enumerate(
                        tone_payloads(rtp_tone, tone_seconds, negotiated_pt))
                )

            if media_duration > 0:
                media_loop_ran = True
                target = (media.address, media.port)
                ssrc = int.from_bytes(new_call_id("x").encode()[-4:], "big")
                seq = 0
                timestamp = 0
                start = time.monotonic()
                frame_index = 0
                frames_done = False
                first_packet = True
                next_send = time.monotonic()
                while True:
                    now = time.monotonic()
                    if now - start >= media_duration:
                        break
                    if now >= next_send:
                        used_frame = False
                        if media_frames and not frames_done:
                            if frame_index >= len(media_frames):
                                if rtp_loop:
                                    frame_index = 0
                                else:
                                    frames_done = True
                            if not frames_done:
                                packet_type, payload, marker = media_frames[frame_index]
                                frame_index += 1
                                used_frame = True
                        if not used_frame:
                            packet_type = negotiated_pt
                            payload = silence_payload(negotiated_pt)
                            marker = first_packet
                        frame = build_rtp_packet(packet_type, seq, timestamp, ssrc,
                                                 payload, marker=marker)
                        try:
                            rtp_sock.sendto(frame, target)
                            rtp_sent += 1
                            # Keep sent RTP for --save-pcap / post-mortem analysis.
                            client.sent.append((time.time(), client.local_ip,
                                                media.address, rtp_port,
                                                media.port, frame))
                        except OSError:
                            pass
                        first_packet = False
                        seq = (seq + 1) & 0xFFFF
                        timestamp = (timestamp + 160) & 0xFFFFFFFF
                        next_send += 0.02
                        if next_send < now - 0.02:
                            # Do not burst after a stall.
                            next_send = now + 0.02
                    wait = max(0.001, min(0.02, next_send - time.monotonic()))
                    readable, _, _ = select.select([client.sock, rtp_sock],
                                                   [], [], wait)
                    if client.sock in readable:
                        msg = client.recv_one(0.01)
                        if msg and msg.is_request and msg.method == "BYE":
                            handle_server_bye(msg)
                            break
                    if rtp_sock in readable:
                        # Drain everything available: a slow reader can build a
                        # backlog and make the echo test look like a packet storm.
                        while True:
                            try:
                                data, addr = rtp_sock.recvfrom(4096)
                            except OSError:
                                break
                            pkt = parse_rtp(data, arrived_at=time.time(),
                                            src=addr[0], dst=client.local_ip,
                                            src_port=addr[1], dst_port=rtp_port)
                            if pkt:
                                rtp_received += 1
                                received_packets.append(pkt)
            else:
                # Short wait so the server has a chance to send media.
                end = time.monotonic() + 0.3
                while time.monotonic() < end:
                    readable, _, _ = select.select([client.sock, rtp_sock], [], [], 0.05)
                    if rtp_sock in readable:
                        try:
                            data, addr = rtp_sock.recvfrom(4096)
                            pkt = parse_rtp(data, arrived_at=time.time(),
                                            src=addr[0], dst=client.local_ip,
                                            src_port=addr[1], dst_port=rtp_port)
                            if pkt:
                                rtp_received += 1
                                received_packets.append(pkt)
                        except OSError:
                            pass

        if duration > 0 and not media_loop_ran and not server_bye:
            # The 200 OK may omit SDP, or --no-sdp may be used.  Still hold
            # the dialog so a caller can wait for the remote BYE.
            deadline = time.monotonic() + duration
            while time.monotonic() < deadline and not server_bye:
                remaining = max(0.05, deadline - time.monotonic())
                readable, _, _ = select.select([client.sock], [], [],
                                               min(0.5, remaining))
                if client.sock not in readable:
                    continue
                msg = client.recv_one(0.01)
                if msg and msg.is_request and msg.method == "BYE":
                    handle_server_bye(msg)

        # Client BYE unless the server already hung up.
        bye_text = ""
        if not server_bye:
            invite_cseq = (parse_sip(auth_text).cseq_num if parse_sip(auth_text) else None) or (
                2 if authenticated else 1)
            bye_text = build_request(
                "BYE", uri, from_uri=from_uri, to_uri=f"sip:{ext}@{host}",
                call_id=call_id, cseq=invite_cseq + 1,
                via_host=client.local_ip, via_port=client.local_port,
                branch=new_branch(), from_tag=from_tag, to_tag=final.to_tag,
                from_display=from_display, contact=contact,
                headers=headers, user_agent=user_agent_value,
            )
            responses += client.transact(bye_text, method="BYE", timeout=4.0)
        final_bye = last_final([m for m in responses if m.cseq_method == "BYE"])
        ok = bool(final_bye and final_bye.status_code < 300) or server_bye

        record_info: dict[str, object] = {}
        if record_path:
            if received_packets:
                stream = RtpStream(src=media.address if media else "", src_port=media.port if media else 0,
                                   dst=client.local_ip, dst_port=rtp_port, ssrc=0)
                for pkt in received_packets:
                    stream.add(pkt)
                try:
                    wav_info = stream.to_wav(record_path)
                    record_info["recorded_wav"] = wav_info["path"]
                    record_info["recorded_seconds"] = wav_info["seconds"]
                except Exception as exc:
                    record_info["record_error"] = f"Could not save received WAV: {exc}"
            else:
                record_info["record_error"] = "No incoming RTP packets; WAV was not written."

        return CallResult(method="INVITE", request=auth_text, responses=responses,
                          sent=client.sent, ok=ok,
                          note="call established" + ("; server BYE" if server_bye else ""),
                          challenge=challenge, authenticated=authenticated,
                          call_id=call_id, rtp_sent=rtp_sent,
                          rtp_received=rtp_received, remote_media=remote_media,
                          user_agent=user_agent_value,
                          extra={"bye": bye_text, **record_info})
    finally:
        client.close()
        if rtp_sock:
            rtp_sock.close()


# ---------------------------------------------------------------------------
# RTP injection
# ---------------------------------------------------------------------------

def inject_rtp(*, host: str, port: int, wav_path: str | None = None,
               tone: float | None = None, dtmf: str | None = None,
               silence: bool = False, stream: RtpStream | None = None,
               payload_type: int = 0, telephone_event: int = 101,
               duration: float | None = None, loop: bool = False,
               ssrc: int | None = None, sequence: int = 0,
               timestamp: int = 0, realtime: bool = True,
               interval: float = 0.02,
               spoof_source: tuple[str, int] | None = None,
               spoof_reference: RtpPacket | None = None,
               inject_iface: str | None = None,
               dry_run: bool = False) -> RtpSendResult:
    """Send RTP frames to ``host:port`` from WAV, tone, DTMF or a capture.

    The packet source can be combined: replay stream first, then DTMF, then a
    WAV or a generated tone.  A missing source fills the time with silence.
    With ``spoof_source`` and ``spoof_reference``, submit packets through Npcap
    with the captured source tuple and an estimated RTP position. By default
    this uses the local loopback; ``inject_iface`` selects a routed network
    adapter. This does not replace the original stream or confirm playback.
    """
    frames: list[tuple[int, bytes, bool]] = []
    sources: list[str] = []
    if wav_path and tone is not None:
        raise ValueError("Use either a WAV file or a tone, not both")
    if stream is not None:
        stream_data = stream_frames(stream)
        if stream_data:
            frames.extend(stream_data)
            sources.append(f"stream SSRC=0x{stream.ssrc:08x}")
            if ssrc is None:
                ssrc = stream.ssrc
    if dtmf:
        events = dtmf_frames(dtmf, payload_type=telephone_event)
        if not events:
            raise ValueError("DTMF string contains no valid digits")
        frames.extend((telephone_event, payload, marker)
                      for payload, marker in events)
        sources.append(f"DTMF {dtmf}")
    if wav_path:
        payloads = wav_payloads(wav_path, payload_type)
        frames.extend((payload_type, payload, index == 0)
                      for index, payload in enumerate(payloads))
        sources.append(f"WAV {wav_path}")
    if tone is not None:
        tone_seconds = duration if duration is not None else 2.0
        payloads = tone_payloads(tone, tone_seconds, payload_type)
        frames.extend((payload_type, payload, index == 0)
                      for index, payload in enumerate(payloads))
        sources.append(f"tone {tone:g} Hz / {tone_seconds:g}s")
    if not frames and silence:
        silence_seconds = duration if duration is not None else 2.0
        count = max(1, int(round(silence_seconds / max(0.001, interval))))
        frames.extend((payload_type, silence_payload(payload_type), index == 0)
                      for index in range(count))
        sources.append("silence")
    if not frames:
        raise ValueError(
            "No RTP source. Use --wav, --tone, --dtmf, --stream or --silence."
        )
    if (spoof_source is None) != (spoof_reference is None):
        raise ValueError("Spoofed RTP requires both source endpoint and reference packet")
    if inject_iface is not None and spoof_source is None:
        raise ValueError("A selected Npcap interface requires a spoofed RTP source")
    if spoof_reference is not None:
        frames = [frame for frame in frames
                  if frame[0] == spoof_reference.payload_type]
        if not frames or any(len(payload) != 160 for _pt, payload, _marker
                             in frames):
            raise ValueError("Spoofed RTP requires 20 ms G.711 audio frames "
                             "matching the captured payload type")
        sequence, timestamp = _continued_rtp_position(
            spoof_reference, time.time(), interval)
        ssrc = spoof_reference.ssrc
    if ssrc is None:
        ssrc = secrets.randbits(32) or 0x53495058
    ssrc &= 0xFFFFFFFF
    sequence &= 0xFFFF
    timestamp &= 0xFFFFFFFF
    source_text = " + ".join(sources)
    target = f"{host}:{port}"

    if dry_run:
        if duration is not None:
            planned = int(duration / max(0.001, interval))
            if not loop:
                planned = min(planned, len(frames))
        else:
            planned = len(frames)
        byte_count = sum(len(payload) for _pt, payload, _marker
                         in frames[: max(0, planned)])
        return RtpSendResult(
            target=target, source=source_text, packets=planned,
            payload_bytes=byte_count, ssrc=ssrc, dry_run=True,
            note="dry-run" + (" (loop)" if loop and duration is None else ""),
        )

    sender = None
    try:
        if spoof_source is not None:
            from scapy.all import (Ether, IP, UDP, Raw, conf, get_if_hwaddr,
                                   getmacbyip, resolve_iface)
            from scapy.data import DLT_EN10MB, DLT_NULL, DLT_RAW, DLT_RAW_ALT
            from scapy.layers.l2 import Loopback

            local_ip, local_port = spoof_source
            peer_ip = host
            if inject_iface is None:
                sender = conf.L2socket(iface=r"\Device\NPF_Loopback")
                link_layer = lambda ip_packet: Loopback() / ip_packet
            else:
                selected = resolve_iface(inject_iface)
                adapter = selected.network_name
                routed = conf.route.route(peer_ip)[0]
                if routed != adapter:
                    raise ValueError(
                        f"Destination {peer_ip} routes through {routed}, "
                        f"not the selected Npcap interface {adapter}.")
                sender = conf.L2socket(iface=adapter)
                datalink = sender.pcap_fd.datalink()
                if datalink == DLT_EN10MB:
                    # The route check keeps getmacbyip's ARP on this adapter.
                    destination_mac = getmacbyip(peer_ip)
                    if not destination_mac:
                        raise ValueError(
                            f"Could not resolve the next-hop MAC for {peer_ip} "
                            f"on {selected.name}.")
                    source_mac = get_if_hwaddr(adapter)
                    link_layer = lambda ip_packet: (Ether(src=source_mac,
                                                          dst=destination_mac)
                                                     / ip_packet)
                elif datalink in (DLT_RAW, DLT_RAW_ALT):
                    link_layer = lambda ip_packet: ip_packet
                elif datalink == DLT_NULL:
                    link_layer = lambda ip_packet: Loopback() / ip_packet
                else:
                    raise ValueError(
                        f"Npcap datalink type {datalink} on {selected.name} "
                        "is not supported for RTP injection.")

            def send_packet(packet: bytes) -> None:
                ip_packet = (IP(src=local_ip, dst=peer_ip)
                             / UDP(sport=local_port, dport=port)
                             / Raw(load=packet))
                sender.send(link_layer(ip_packet))
        else:
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sender.connect((host, port))
            local_ip, local_port = sender.getsockname()
            peer_ip = sender.getpeername()[0]

            def send_packet(packet: bytes) -> None:
                sender.send(packet)
    except Exception:
        if sender is not None:
            sender.close()
        raise
    if spoof_reference is not None:
        # Account for the time spent opening Npcap before the first send.
        sequence, timestamp = _continued_rtp_position(
            spoof_reference, time.time(), interval)
    sent: list[tuple[float, str, str, int, int, bytes]] = []
    packets = 0
    payload_bytes = 0
    started = time.monotonic()
    next_send = started
    index = 0
    interrupted = False
    try:
        while True:
            now = time.monotonic()
            if duration is not None and now - started >= duration:
                break
            if index >= len(frames):
                if loop:
                    index = 0
                else:
                    break
            packet_type, payload, marker = frames[index]
            packet = build_rtp_packet(packet_type, sequence, timestamp, ssrc,
                                       payload, marker=marker)
            send_packet(packet)
            sent.append((time.time(), local_ip, peer_ip, local_port, port,
                         packet))
            packets += 1
            payload_bytes += len(payload)
            sequence = (sequence + 1) & 0xFFFF
            timestamp = (timestamp + 160) & 0xFFFFFFFF
            index += 1
            if realtime:
                next_send += interval
                delay = next_send - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                elif delay < -1.0:
                    next_send = time.monotonic()
    except KeyboardInterrupt:
        interrupted = True
    finally:
        sender.close()

    note = ""
    if interrupted:
        note = "interrupted"
    elif not loop and index >= len(frames) and (
            duration is None or (time.monotonic() - started) < duration - interval):
        note = "source exhausted"
    if spoof_source is not None:
        path = "network interface" if inject_iface else "loopback"
        note = (note + "; " if note else "") + (
            f"Npcap {path} submitted forged RTP; delivery/playback unverified")
    return RtpSendResult(
        target=target, source=source_text, packets=packets,
        payload_bytes=payload_bytes, duration=round(time.monotonic() - started, 3),
        ssrc=ssrc, note=note, sent=sent,
    )


# ---------------------------------------------------------------------------
# BYE / CANCEL against a captured dialog
# ---------------------------------------------------------------------------

def send_bye(dialog: SipDialog, *, role: str = "caller", host: str | None = None,
             port: int = 5060, credentials: Credentials | None = None,
             pai: str | None = None, pai_display: str | None = None,
             rpid: str | None = None,
             domain: str | None = None, cseq: int | None = None,
             ruri: str | None = None, peer: bool = False,
             reason: str | None = None, timeout: float = 5.0,
             user_agent_value: str = "SIPX/1.0",
             extra_headers: Sequence[tuple[str, str]] | None = None,
             dry_run: bool = False) -> SendResult:
    if role not in ("caller", "callee"):
        raise ValueError("role must be caller or callee")
    sender = dialog.party_for_role(role)
    receiver = dialog.other_party(role)
    if not sender.tag:
        raise ValueError(f"{role} tag is not known; the dialog is not reconstructable")
    if not receiver.tag:
        raise ValueError(f"peer tag is not known yet ({receiver.uri}); CANCEL is more appropriate")
    domain = domain or (host or dialog_pbx_host(dialog, host or "127.0.0.1"))
    if ruri:
        target_uri = ruri
        parsed = parse_uri(target_uri)
        target_host = host or parsed.host or dialog_pbx_host(dialog, "127.0.0.1")
        target_port = port or parsed.port or 5060
    elif peer:
        contact = receiver.contact or receiver.uri
        parsed = parse_uri(contact)
        target_uri = contact
        target_host = host or parsed.host or dialog_pbx_host(dialog, "127.0.0.1")
        target_port = port or parsed.port or 5060
    else:
        target_host = host or dialog_pbx_host(dialog, "127.0.0.1")
        target_port = port or 5060
        target_uri = f"sip:{receiver.user or receiver.uri}@{target_host}"
    cseq_value = cseq if cseq is not None else dialog.next_cseq(role)
    headers = list(extra_headers or [])
    if reason:
        headers.append(("Reason", reason))
    if pai:
        header = pai_header(pai, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))
    if rpid:
        header = rpid_header(rpid, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))

    with SipClient(target_host, target_port, timeout=timeout) as client:
        def builder(cseq_num, auth_name, auth_value):
            params = dict(
                method="BYE", uri=target_uri, from_uri=sender.uri,
                to_uri=receiver.uri, call_id=dialog.call_id, cseq=cseq_num,
                via_host=client.local_ip, via_port=client.local_port,
                from_tag=sender.tag, to_tag=receiver.tag,
                from_display=sender.display, to_display=receiver.display,
                headers=headers, user_agent=user_agent_value,
            )
            if auth_name == "Authorization":
                params["authorization"] = auth_value
            elif auth_name == "Proxy-Authorization":
                params["proxy_authorization"] = auth_value
            return build_request(**params)

        text = builder(cseq_value, None, None)
        if dry_run:
            return SendResult(method="BYE", request=text, ok=True, note="dry-run",
                              extra={"target": f"{target_host}:{target_port}",
                                     "ruri": target_uri})
        responses = client.transact(text, method="BYE", timeout=timeout)
        final = last_final(responses)
        authenticated = False
        challenge = None
        if final and final.status_code in (401, 407) and credentials:
            challenge, proxy = parse_challenges(responses)
            if challenge:
                value = digest_authorization(challenge, "BYE", target_uri,
                                             credentials.username, credentials.password)
                text2 = builder(cseq_value + 1,
                                "Proxy-Authorization" if proxy else "Authorization", value)
                responses += client.transact(text2, method="BYE", timeout=timeout)
                text = text2
                authenticated = True
        final = last_final(responses)
        return SendResult(method="BYE", request=text, responses=responses,
                          sent=client.sent, ok=bool(final and final.status_code < 300),
                          challenge=challenge, authenticated=authenticated,
                          extra={"target": f"{target_host}:{target_port}",
                                 "ruri": target_uri, "cseq": cseq_value})


def send_cancel(dialog: SipDialog, *, role: str = "caller", host: str | None = None,
                port: int = 5060, credentials: Credentials | None = None,
                pai: str | None = None, pai_display: str | None = None,
                domain: str | None = None,
                timeout: float = 4.0, user_agent_value: str = "SIPX/1.0",
                extra_headers: Sequence[tuple[str, str]] | None = None,
                dry_run: bool = False) -> SendResult:
    invite = dialog.pending_invite
    if invite is None:
        # Find the last INVITE from the requested role.
        invite = dialog.last_invite.get(role)
    if invite is None:
        raise ValueError("No INVITE found for this dialog")
    if invite.method != "INVITE":
        raise ValueError("The selected request is not an INVITE")
    if not dry_run and (dialog.state in ("established", "confirmed",
                                        "terminated", "cancelled")
                        or dialog.state.startswith("failed")):
        raise ValueError(
            f"Dialog is already {dialog.state}; CANCEL only works while the "
            f"INVITE is pending. Use BYE for an established call."
        )
    sender = parse_name_addr(invite.get("From"))
    receiver = parse_name_addr(invite.get("To"))
    if not sender.tag:
        raise ValueError("INVITE has no From tag")
    # RFC 3261 §9.2: if a provisional response supplied a To tag, CANCEL
    # should carry it even though the original INVITE's To had no tag.
    to_tag = receiver.tag or dialog.other_party(role).tag
    if host:
        target_host = host
    else:
        target_host = invite.dst or dialog_pbx_host(dialog, "127.0.0.1")
    target_port = port or invite.dst_port or 5060
    target_uri = invite.uri or f"sip:{target_host}"
    cseq_value = invite.cseq_num or 1
    branch = invite.branch
    headers = list(extra_headers or [])
    if pai:
        header = pai_header(pai, domain=domain or target_host, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))

    with SipClient(target_host, target_port, timeout=timeout) as client:
        text = build_request(
            "CANCEL", target_uri, from_uri=sender.uri, to_uri=receiver.uri,
            call_id=invite.call_id or dialog.call_id, cseq=cseq_value,
            via_host=client.local_ip, via_port=client.local_port,
            branch=branch, from_tag=sender.tag, to_tag=to_tag,
            from_display=sender.display, to_display=receiver.display,
            headers=headers, user_agent=user_agent_value,
        )
        if dry_run:
            return SendResult(method="CANCEL", request=text, ok=True, note="dry-run",
                              extra={"target": f"{target_host}:{target_port}",
                                     "ruri": target_uri, "branch": branch})
        client.send_only(text)
        # CANCEL and the INVITE share the transaction; collect both 200 and 487.
        responses = client.drain(timeout, call_id=invite.call_id or dialog.call_id)
        cancel_ok = any(m.is_response and m.cseq_method == "CANCEL"
                        and (m.status_code or 0) < 300 for m in responses)
        final = last_final(responses)
        return SendResult(method="CANCEL", request=text, responses=responses,
                          sent=client.sent, ok=cancel_ok,
                          note="" if cancel_ok else "CANCEL without 2xx",
                          extra={"target": f"{target_host}:{target_port}",
                                 "ruri": target_uri, "branch": branch,
                                 "cseq": cseq_value})


# ---------------------------------------------------------------------------
# MESSAGE / REFER / generic
# ---------------------------------------------------------------------------

def send_message(*, host: str, port: int = 5060, to_user: str, from_user: str = "sipx",
                 domain: str | None = None, text: str = "SIPX test message",
                 credentials: Credentials | None = None, dialog: SipDialog | None = None,
                 role: str = "caller", pai: str | None = None,
                 pai_display: str | None = None,
                 user_agent_value: str = "SIPX/1.0",
                 timeout: float = 6.0, extra_headers: Sequence[tuple[str, str]] | None = None,
                 dry_run: bool = False) -> SendResult:
    domain = domain or host
    headers = list(extra_headers or [])
    if pai:
        header = pai_header(pai, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))
    body = text.encode("utf-8")
    with SipClient(host, port, timeout=timeout) as client:
        if dialog is not None:
            sender = dialog.party_for_role(role)
            receiver = dialog.other_party(role)
            ruri = f"sip:{receiver.user or to_user}@{host}"
            call_id = dialog.call_id
            from_tag = sender.tag
            to_tag = receiver.tag
            from_uri = sender.uri
            cseq = dialog.next_cseq(role)
            contact = f"sip:{sender.user or from_user}@{client.local_ip}:{client.local_port}"
        else:
            ruri = f"sip:{to_user}@{host}"
            call_id = new_call_id("sipx-msg")
            from_tag = new_tag()
            to_tag = None
            from_uri = normalize_user(from_user, domain)
            cseq = 1
            contact = f"sip:{from_user}@{client.local_ip}:{client.local_port}"

        def builder(cseq_num, auth_name, auth_value):
            params = dict(
                method="MESSAGE", uri=ruri, from_uri=from_uri,
                to_uri=f"sip:{to_user}@{host}", call_id=call_id, cseq=cseq_num,
                via_host=client.local_ip, via_port=client.local_port,
                from_tag=from_tag, to_tag=to_tag, contact=contact,
                headers=headers, body=body, content_type="text/plain",
                user_agent=user_agent_value,
            )
            if auth_name == "Authorization":
                params["authorization"] = auth_value
            elif auth_name == "Proxy-Authorization":
                params["proxy_authorization"] = auth_value
            return build_request(**params)

        text_req = builder(cseq, None, None)
        if dry_run:
            return SendResult(method="MESSAGE", request=text_req, ok=True, note="dry-run")
        responses = client.transact(text_req, method="MESSAGE", timeout=timeout)
        final = last_final(responses)
        authenticated = False
        challenge = None
        if final and final.status_code in (401, 407) and credentials:
            challenge, proxy = parse_challenges(responses)
            if challenge:
                value = digest_authorization(challenge, "MESSAGE", ruri,
                                             credentials.username, credentials.password,
                                             body=body)
                text_req = builder(cseq + 1,
                                   "Proxy-Authorization" if proxy else "Authorization",
                                   value)
                responses += client.transact(text_req, method="MESSAGE", timeout=timeout)
                authenticated = True
        final = last_final(responses)
        return SendResult(method="MESSAGE", request=text_req, responses=responses,
                          sent=client.sent, ok=bool(final and final.status_code < 300),
                          challenge=challenge, authenticated=authenticated)


def send_refer(dialog: SipDialog, *, refer_to: str, role: str = "caller",
               host: str | None = None, port: int = 5060,
               credentials: Credentials | None = None, domain: str | None = None,
               user_agent_value: str = "SIPX/1.0", timeout: float = 6.0,
               extra_headers: Sequence[tuple[str, str]] | None = None,
               dry_run: bool = False) -> SendResult:
    sender = dialog.party_for_role(role)
    receiver = dialog.other_party(role)
    if not sender.tag or not receiver.tag:
        raise ValueError("Dialog tags are incomplete")
    target_host = host or dialog_pbx_host(dialog, "127.0.0.1")
    target_uri = f"sip:{receiver.user or receiver.uri}@{target_host}"
    headers = list(extra_headers or [])
    refer_uri = refer_to.strip()
    if not refer_uri.lower().startswith(("sip:", "sips:", "tel:")):
        refer_uri = f"sip:{refer_uri}@{domain or target_host}"
    headers.append(("Refer-To", f"<{refer_uri}>"))
    headers.append(("Referred-By", f"<{sender.uri}>"))
    with SipClient(target_host, port, timeout=timeout) as client:
        def builder(cseq_num, auth_name, auth_value):
            params = dict(
                method="REFER", uri=target_uri, from_uri=sender.uri,
                to_uri=receiver.uri, call_id=dialog.call_id, cseq=cseq_num,
                via_host=client.local_ip, via_port=client.local_port,
                branch=new_branch(), from_tag=sender.tag, to_tag=receiver.tag,
                from_display=sender.display, to_display=receiver.display,
                headers=headers, user_agent=user_agent_value,
            )
            if auth_name == "Authorization":
                params["authorization"] = auth_value
            elif auth_name == "Proxy-Authorization":
                params["proxy_authorization"] = auth_value
            return build_request(**params)

        text = builder(dialog.next_cseq(role), None, None)
        if dry_run:
            return SendResult(method="REFER", request=text, ok=True, note="dry-run")
        responses = client.transact(text, method="REFER", timeout=timeout)
        final = last_final(responses)
        authenticated = False
        challenge = None
        if final and final.status_code in (401, 407) and credentials:
            challenge, proxy = parse_challenges(responses)
            if challenge:
                value = digest_authorization(challenge, "REFER", target_uri,
                                             credentials.username, credentials.password)
                text = builder(dialog.next_cseq(role) + 1,
                               "Proxy-Authorization" if proxy else "Authorization", value)
                responses += client.transact(text, method="REFER", timeout=timeout)
                authenticated = True
        final = last_final(responses)
        return SendResult(method="REFER", request=text, responses=responses,
                          sent=client.sent, ok=bool(final and final.status_code < 300),
                          challenge=challenge, authenticated=authenticated)


def send_generic(*, method: str, host: str, port: int = 5060, user: str = "sipx",
                 domain: str | None = None, to_user: str | None = None,
                 credentials: Credentials | None = None, body: str = "",
                 content_type: str | None = None,
                 dialog: SipDialog | None = None, role: str = "caller",
                 ruri: str | None = None, to_uri: str | None = None,
                 cseq: int | None = None,
                 pai: str | None = None, pai_display: str | None = None,
                 rpid: str | None = None, privacy: str | None = None,
                 extra_headers: Sequence[tuple[str, str]] | None = None,
                 user_agent_value: str = "SIPX/1.0", timeout: float = 6.0,
                 dry_run: bool = False) -> SendResult:
    method = method.upper()
    domain = domain or host
    headers = list(extra_headers or [])
    if pai:
        header = pai_header(pai, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))
    if rpid:
        header = rpid_header(rpid, domain=domain, display=pai_display)
        if header:
            name, value = header.split(":", 1)
            headers.append((name, value.strip()))
    if privacy:
        headers.append(("Privacy", privacy))
    body_bytes = body.encode("utf-8")
    with SipClient(host, port, timeout=timeout) as client:
        if dialog is not None:
            sender = dialog.party_for_role(role)
            receiver = dialog.other_party(role)
            target_uri = ruri or f"sip:{receiver.user or receiver.uri}@{host}"
            call_id = dialog.call_id
            from_tag = sender.tag
            to_tag = receiver.tag
            from_uri = sender.uri
            to_uri_value = to_uri or receiver.uri
            cseq_value = cseq if cseq is not None else dialog.next_cseq(role)
        else:
            target_uri = ruri or f"sip:{to_user or host}@{host}"
            call_id = new_call_id("sipx-gen")
            from_tag = new_tag()
            to_tag = None
            from_uri = normalize_user(user, domain)
            to_uri_value = to_uri or f"sip:{to_user or host}@{host}"
            cseq_value = cseq or 1
        contact = f"sip:{user}@{client.local_ip}:{client.local_port}"

        def builder(cseq_num, auth_name, auth_value):
            params = dict(
                method=method, uri=target_uri, from_uri=from_uri, to_uri=to_uri_value,
                call_id=call_id, cseq=cseq_num, via_host=client.local_ip,
                via_port=client.local_port, from_tag=from_tag, to_tag=to_tag,
                contact=contact, headers=headers,
                body=body_bytes if body_bytes else b"",
                content_type=content_type,
                user_agent=user_agent_value,
            )
            if auth_name == "Authorization":
                params["authorization"] = auth_value
            elif auth_name == "Proxy-Authorization":
                params["proxy_authorization"] = auth_value
            return build_request(**params)

        text = builder(cseq_value, None, None)
        if dry_run:
            return SendResult(method=method, request=text, ok=True, note="dry-run")
        responses = client.transact(text, method=method, timeout=timeout)
        final = last_final(responses)
        authenticated = False
        challenge = None
        if final and final.status_code in (401, 407) and credentials:
            challenge, proxy = parse_challenges(responses)
            if challenge:
                value = digest_authorization(challenge, method, target_uri,
                                             credentials.username, credentials.password,
                                             body=body_bytes)
                text = builder(cseq_value + 1,
                               "Proxy-Authorization" if proxy else "Authorization", value)
                responses += client.transact(text, method=method, timeout=timeout)
                authenticated = True
        final = last_final(responses)
        return SendResult(method=method, request=text, responses=responses,
                          sent=client.sent, ok=bool(final and final.status_code < 300),
                          challenge=challenge, authenticated=authenticated)
