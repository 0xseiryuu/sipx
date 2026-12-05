"""Reconstruct SIP dialogs / registrations and RTP media from a packet stream."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Iterable

from .rtp import RtpPacket, RtpStream
from .sipmsg import (
    NameAddr,
    SipMessage,
    SipURI,
    parse_name_addr,
    parse_uri,
    short,
    split_header_value,
)


@dataclass
class Party:
    uri: str = ""
    display: str | None = None
    tag: str | None = None
    contact: str | None = None
    ip: str | None = None
    port: int | None = None
    media_ip: str | None = None
    media_port: int | None = None

    @property
    def user(self) -> str | None:
        return parse_uri(self.uri).user

    @property
    def host(self) -> str:
        return parse_uri(self.uri).host

    @property
    def label(self) -> str:
        user = self.user or self.uri or "?"
        if self.display:
            return f'"{self.display}" <{user}>'
        return user

    def update_from(self, addr: NameAddr) -> None:
        if addr.uri:
            self.uri = addr.uri
        if addr.display:
            self.display = addr.display
        if addr.tag:
            self.tag = addr.tag

    def to_dict(self) -> dict[str, object]:
        return {
            "uri": self.uri, "display": self.display, "tag": self.tag,
            "contact": self.contact, "ip": self.ip, "port": self.port,
            "media_ip": self.media_ip, "media_port": self.media_port,
        }


@dataclass
class SipDialog:
    call_id: str
    kind: str = "transaction"
    messages: list[SipMessage] = field(default_factory=list)
    caller: Party = field(default_factory=Party)
    callee: Party = field(default_factory=Party)
    state: str = "unknown"
    start_time: float = 0.0
    end_time: float = 0.0
    established_at: float | None = None
    terminated_at: float | None = None
    pbx_hosts: list[str] = field(default_factory=list)
    request_uris: list[str] = field(default_factory=list)
    pai: list[NameAddr] = field(default_factory=list)
    rpid: list[NameAddr] = field(default_factory=list)
    auth_usernames: list[str] = field(default_factory=list)
    diversions: list[NameAddr] = field(default_factory=list)
    cseq: dict[str, int] = field(default_factory=lambda: {"caller": 0, "callee": 0})
    last_request: dict[str, SipMessage] = field(default_factory=dict)
    last_invite: dict[str, SipMessage] = field(default_factory=dict)
    pending_invite: SipMessage | None = None
    routes: list[str] = field(default_factory=list)
    rtp_streams: list[RtpStream] = field(default_factory=list)

    @property
    def index(self) -> int:
        return getattr(self, "_index", 0)

    @property
    def caller_tag(self) -> str | None:
        return self.caller.tag

    @property
    def callee_tag(self) -> str | None:
        return self.callee.tag

    @property
    def duration(self) -> float:
        if self.established_at and self.terminated_at:
            return max(0.0, self.terminated_at - self.established_at)
        return max(0.0, self.end_time - self.start_time)

    @property
    def methods(self) -> list[str]:
        result = []
        for msg in self.messages:
            label = msg.method or f"{msg.status_code}"
            if label and label not in result:
                result.append(label)
        return result

    def party_for_role(self, role: str) -> Party:
        return self.caller if role == "caller" else self.callee

    def other_party(self, role: str) -> Party:
        return self.callee if role == "caller" else self.caller

    def role_of(self, msg: SipMessage) -> str | None:
        tag = msg.from_tag
        if tag and self.caller.tag and tag == self.caller.tag:
            return "caller"
        if tag and self.callee.tag and tag == self.callee.tag:
            return "callee"
        # Fall back to URI user matching.
        user = msg.from_addr.user
        if user and self.caller.user and user == self.caller.user:
            return "caller"
        if user and self.callee.user and user == self.callee.user:
            return "callee"
        return None

    def last_cseq_for(self, role: str) -> int:
        return self.cseq.get(role, 0)

    def next_cseq(self, role: str) -> int:
        return self.last_cseq_for(role) + 1

    def summary_row(self) -> list[str]:
        return [
            str(self.index),
            short(self.call_id, 24),
            self.state,
            f"{self.caller.label} -> {self.callee.label}",
            time.strftime("%H:%M:%S", time.localtime(self.start_time)) if self.start_time else "-",
            f"{self.duration:.1f}s" if self.kind == "call" else "-",
            str(len(self.messages)),
            str(len(self.rtp_streams)),
        ]

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index, "call_id": self.call_id, "kind": self.kind,
            "state": self.state, "caller": self.caller.to_dict(),
            "callee": self.callee.to_dict(), "start_time": self.start_time,
            "end_time": self.end_time, "pbx_hosts": self.pbx_hosts,
            "request_uris": self.request_uris,
            "pai": [p.raw for p in self.pai],
            "rpid": [p.raw for p in self.rpid],
            "auth_usernames": self.auth_usernames,
            "diversions": [d.raw for d in self.diversions],
            "cseq": self.cseq, "messages": len(self.messages),
            "rtp_streams": len(self.rtp_streams),
        }


class CaptureState:
    """State built from SIP and RTP packets (live or from a pcap)."""

    def __init__(self, source: str = "") -> None:
        self.source = source
        self.dialogs: dict[str, SipDialog] = {}
        self.rtp_streams: dict[tuple[str, int, str, int, int], RtpStream] = {}
        self.messages: list[SipMessage] = []
        self.packets = 0
        self.sip_packets = 0
        self.rtp_packets = 0
        self.other_packets = 0
        self.start_time: float | None = None
        self.end_time: float | None = None
        self._sealed = False

    # -- ingestion --------------------------------------------------------
    def touch(self, timestamp: float) -> None:
        if not timestamp:
            return
        if self.start_time is None or timestamp < self.start_time:
            self.start_time = timestamp
        if self.end_time is None or timestamp > self.end_time:
            self.end_time = timestamp

    def ingest_sip(self, msg: SipMessage) -> SipDialog:
        self.packets += 1
        self.sip_packets += 1
        self.touch(msg.timestamp)
        self.messages.append(msg)
        call_id = msg.call_id or f"no-call-id-{msg.index}"
        dialog = self.dialogs.get(call_id)
        if dialog is None:
            dialog = SipDialog(call_id=call_id)
            self.dialogs[call_id] = dialog
        self._add_to_dialog(dialog, msg)
        self._sealed = False
        return dialog

    def ingest_rtp(self, packet: RtpPacket) -> RtpStream:
        self.packets += 1
        self.rtp_packets += 1
        self.touch(packet.arrived_at)
        key = (packet.src, packet.src_port, packet.dst, packet.dst_port, packet.ssrc)
        stream = self.rtp_streams.get(key)
        if stream is None:
            stream = RtpStream(src=packet.src, src_port=packet.src_port,
                               dst=packet.dst, dst_port=packet.dst_port,
                               ssrc=packet.ssrc)
            self.rtp_streams[key] = stream
        stream.add(packet)
        self._sealed = False
        return stream

    def count_other(self, timestamp: float = 0.0) -> None:
        self.packets += 1
        self.other_packets += 1
        self.touch(timestamp)

    # -- dialog assembly --------------------------------------------------
    def _add_to_dialog(self, dialog: SipDialog, msg: SipMessage) -> None:
        first = not dialog.messages
        dialog.messages.append(msg)
        if not dialog.start_time:
            dialog.start_time = msg.timestamp
        dialog.end_time = max(dialog.end_time, msg.timestamp)

        for pai in msg.pai:
            if pai.raw not in [x.raw for x in dialog.pai]:
                dialog.pai.append(pai)
        for rpid in msg.rpid:
            if rpid.raw not in [x.raw for x in dialog.rpid]:
                dialog.rpid.append(rpid)
        if msg.auth_username and msg.auth_username not in dialog.auth_usernames:
            dialog.auth_usernames.append(msg.auth_username)
        for value in msg.get_all("Diversion"):
            for item in split_header_value(value):
                addr = parse_name_addr(item)
                if addr.raw and addr.raw not in [x.raw for x in dialog.diversions]:
                    dialog.diversions.append(addr)
        for value in msg.get_all("Record-Route"):
            for item in split_header_value(value):
                if item and item not in dialog.routes:
                    dialog.routes.append(item)
        if msg.uri and msg.uri not in dialog.request_uris:
            dialog.request_uris.append(msg.uri)
        if msg.dst and msg.dst not in dialog.pbx_hosts:
            # Requests are usually addressed to the PBX; keep every destination
            # as a candidate.  The UI/actions can pick peer vs PBX.
            dialog.pbx_hosts.append(msg.dst)

        if first:
            self._initialize_parties(dialog, msg)
            # A 401/407 challenge is a separate transaction; its To tag is not
            # the remote dialog tag.  Do not let it leak into a later BYE.
            if msg.is_response and msg.status_code in (401, 407):
                dialog.callee.tag = None
        else:
            self._update_parties(dialog, msg)

        request_role = dialog.role_of(msg)
        if request_role is None:
            request_role = "caller"
        # A response preserves the From/To of the request, so the actual
        # sender of a response is the *other* party.
        sender_role = request_role if msg.is_request else (
            "callee" if request_role == "caller" else "caller")
        if msg.is_request:
            num = msg.cseq_num or 0
            if num >= dialog.cseq.get(sender_role, 0):
                dialog.cseq[sender_role] = num
            dialog.last_request[sender_role] = msg
            if msg.method == "INVITE":
                dialog.last_invite[sender_role] = msg
                dialog.pending_invite = msg
            elif msg.method in ("BYE", "CANCEL"):
                dialog.pending_invite = None
        self._update_state(dialog, msg, sender_role)

    def _initialize_parties(self, dialog: SipDialog, msg: SipMessage) -> None:
        dialog.kind = self._kind_for(msg)
        dialog.caller.update_from(msg.from_addr)
        dialog.callee.update_from(msg.to_addr)
        if msg.is_request:
            dialog.caller.ip = msg.src
            dialog.caller.port = msg.src_port
            contact = msg.contact_addr
            if contact:
                dialog.caller.contact = contact.uri
                parsed = parse_uri(contact.uri)
                dialog.caller.ip = parsed.host or dialog.caller.ip
                dialog.caller.port = parsed.port or dialog.caller.port
            sdp = msg.sdp
            media = sdp.audio() if sdp else None
            if media and media.address:
                dialog.caller.media_ip = media.address
                dialog.caller.media_port = media.port
        else:
            dialog.caller.ip = msg.dst
            dialog.callee.ip = msg.src
            dialog.caller.port = msg.dst_port
            dialog.callee.port = msg.src_port
            contact = msg.contact_addr
            if contact:
                # In a REGISTER response Contact identifies the registering
                # UA (the caller), not the registrar that sent the response.
                contact_party = dialog.caller if msg.cseq_method == "REGISTER" else dialog.callee
                contact_party.contact = contact.uri
                parsed = parse_uri(contact.uri)
                contact_party.ip = parsed.host or contact_party.ip
                contact_party.port = parsed.port or contact_party.port
            sdp = msg.sdp
            media = sdp.audio() if sdp else None
            if media and media.address:
                dialog.callee.media_ip = media.address
                dialog.callee.media_port = media.port

    def _update_parties(self, dialog: SipDialog, msg: SipMessage) -> None:
        request_role = dialog.role_of(msg)
        if request_role is None:
            request_role = "caller"
        if msg.is_request:
            sender_role = request_role
        else:
            # Responses copy From/To from the request.  The responder is the
            # party in To, i.e. the opposite of the original requester.
            sender_role = "callee" if request_role == "caller" else "caller"
        sender = dialog.party_for_role(sender_role)
        receiver = dialog.other_party(sender_role)

        # Tags: From tag = requester, To tag = responder.
        code = msg.status_code or 0
        if msg.is_request:
            if msg.from_tag and not sender.tag:
                sender.tag = msg.from_tag
            if msg.to_tag and not receiver.tag:
                receiver.tag = msg.to_tag
        elif code in (401, 407):
            # Authentication challenge transaction: ignore its To tag.
            if msg.from_tag and not receiver.tag:
                receiver.tag = msg.from_tag
        elif msg.cseq_method == "INVITE" and code in (180, 181, 182, 183, 200):
            # The dialog tag is the To tag of the 1xx/2xx for the INVITE that
            # actually establishes the call, not the tag from a 401 challenge.
            if msg.to_tag:
                sender.tag = msg.to_tag
            if msg.from_tag and not receiver.tag:
                receiver.tag = msg.from_tag
        else:
            if msg.from_tag and not receiver.tag:
                receiver.tag = msg.from_tag
            if msg.to_tag and not sender.tag:
                sender.tag = msg.to_tag

        sender.ip = msg.src or sender.ip
        sender.port = msg.src_port or sender.port
        contact = msg.contact_addr
        if contact:
            # REGISTER responses carry the registrant's Contact, not the
            # registrar's.  Every other response describes the sender.
            contact_party = (receiver if (not msg.is_request and msg.cseq_method == "REGISTER")
                             else sender)
            contact_party.contact = contact.uri
            parsed = parse_uri(contact.uri)
            contact_party.ip = parsed.host or contact_party.ip
            contact_party.port = parsed.port or contact_party.port
        sdp = msg.sdp
        media = sdp.audio() if sdp else None
        if media and media.address:
            sender.media_ip = media.address
            sender.media_port = media.port

    @staticmethod
    def _kind_for(msg: SipMessage) -> str:
        # A response carries its method in CSeq, not in the start line, so a
        # capture that begins mid-dialog still reconstructs the right kind.
        method = msg.method or msg.cseq_method or ""
        if method == "INVITE":
            return "call"
        if method == "REGISTER":
            return "registration"
        if method in ("SUBSCRIBE", "NOTIFY", "PUBLISH"):
            return "presence"
        if method == "MESSAGE":
            return "message"
        return "transaction"

    def _update_state(self, dialog: SipDialog, msg: SipMessage, role: str) -> None:
        if dialog.kind == "call":
            if msg.is_request:
                if msg.method == "INVITE" and (dialog.state in (
                        "unknown", "failed", "challenged")
                        or dialog.state.startswith("failed ")):
                    dialog.state = "calling"
                elif msg.method == "ACK" and dialog.state in ("established", "calling"):
                    dialog.state = "established"
                elif msg.method == "BYE":
                    dialog.state = "terminated"
                    dialog.terminated_at = msg.timestamp
                    dialog.pending_invite = None
                elif msg.method == "CANCEL":
                    dialog.state = "cancelled"
                    dialog.terminated_at = msg.timestamp
                    dialog.pending_invite = None
            else:
                code = msg.status_code or 0
                if code == 180:
                    dialog.state = "ringing"
                elif code in (181, 182, 183):
                    dialog.state = "early"
                elif code == 200 and msg.cseq_method == "INVITE":
                    dialog.state = "established"
                    dialog.established_at = msg.timestamp
                    dialog.pending_invite = None
                elif code == 200 and msg.cseq_method == "BYE":
                    dialog.state = "terminated"
                    dialog.terminated_at = msg.timestamp
                elif code in (401, 407) and msg.cseq_method == "INVITE":
                    # Digest challenge, not a failed call: a retry INVITE follows.
                    if dialog.state not in ("terminated", "cancelled"):
                        dialog.state = "challenged"
                elif code in (486, 480, 404, 403) and msg.cseq_method == "INVITE":
                    dialog.pending_invite = None
                    if dialog.state not in ("terminated", "cancelled"):
                        dialog.state = f"failed {code}"
                elif code == 487:
                    dialog.state = "cancelled"
                    dialog.terminated_at = msg.timestamp
                    dialog.pending_invite = None
                elif code >= 300 and msg.cseq_method == "INVITE" and dialog.state == "calling":
                    dialog.pending_invite = None
                    dialog.state = f"failed {code}"
        elif dialog.kind == "registration":
            if msg.is_response:
                code = msg.status_code or 0
                if code == 401 or code == 407:
                    dialog.state = "challenged"
                elif code == 200:
                    expires = msg.get("Expires")
                    contact = msg.get("Contact") or ""
                    if (expires and expires.strip().startswith("0")) or "expires=0" in contact:
                        dialog.state = "unregistered"
                    else:
                        dialog.state = "registered"
                elif code >= 300:
                    dialog.state = f"failed {code}"
        else:
            if msg.is_response:
                code = msg.status_code or 0
                if code == 401 or code == 407:
                    dialog.state = "challenged"
                elif 200 <= code < 300:
                    dialog.state = "completed"
                elif code >= 300:
                    dialog.state = f"failed {code}"

    # -- post processing --------------------------------------------------
    def finalize(self) -> None:
        if self._sealed:
            return
        self._sealed = True
        for idx, dialog in enumerate(self.dialogs.values(), 1):
            setattr(dialog, "_index", idx)
            dialog.rtp_streams = []
        for stream in self.rtp_streams.values():
            stream.dialog_id = None
            best: tuple[float, SipDialog | None] = (0.0, None)
            for dialog in self.dialogs.values():
                score = self._stream_dialog_score(stream, dialog)
                if score > best[0]:
                    best = (score, dialog)
            if best[1] is not None:
                stream.dialog_id = best[1].index
                best[1].rtp_streams.append(stream)
        # Sort streams by first packet for stable numbering.
        for dialog in self.dialogs.values():
            dialog.rtp_streams.sort(key=lambda s: s.first_time)

    def _stream_dialog_score(self, stream: RtpStream, dialog: SipDialog) -> float:
        score = 0.0
        endpoints = [
            (dialog.caller.media_ip, dialog.caller.media_port),
            (dialog.callee.media_ip, dialog.callee.media_port),
        ]
        if any(ip and ip == stream.src and port == stream.src_port for ip, port in endpoints):
            score += 3.0
        if any(ip and ip == stream.dst and port == stream.dst_port for ip, port in endpoints):
            score += 3.0
        participant_ips = {x for x in (dialog.caller.ip, dialog.callee.ip,
                                       dialog.caller.media_ip, dialog.callee.media_ip) if x}
        if stream.src in participant_ips:
            score += 1.0
        if stream.dst in participant_ips:
            score += 1.0
        pbx = set(dialog.pbx_hosts)
        if stream.src in pbx or stream.dst in pbx:
            score += 0.5
        return score

    # -- views ------------------------------------------------------------
    def ordered_dialogs(self) -> list[SipDialog]:
        self.finalize()
        return sorted(self.dialogs.values(), key=lambda d: d.start_time or 0)

    def dialog_by_index(self, index: int) -> SipDialog | None:
        self.finalize()
        for dialog in self.dialogs.values():
            if dialog.index == index:
                return dialog
        return None

    def ordered_streams(self) -> list[RtpStream]:
        self.finalize()
        return sorted(self.rtp_streams.values(), key=lambda s: (s.first_time, s.src_port))

    def stream_by_index(self, index: int) -> RtpStream | None:
        streams = self.ordered_streams()
        if 1 <= index <= len(streams):
            return streams[index - 1]
        return None

    def identities(self) -> list[dict[str, object]]:
        self.finalize()
        rows = []
        for dialog in self.ordered_dialogs():
            from_user = dialog.caller.user or ""
            to_user = dialog.callee.user or ""
            pai_users = [p.user or "" for p in dialog.pai]
            auth_users = list(dialog.auth_usernames)
            contact_users = []
            for party in (dialog.caller, dialog.callee):
                if party.contact:
                    user = parse_uri(party.contact).user
                    if user:
                        contact_users.append(user)
            known = {x for x in (from_user, to_user) if x}
            mismatch = bool(
                (pai_users and any(u and u not in known for u in pai_users))
                or (auth_users and any(u and u not in known for u in auth_users))
                or (contact_users and any(u and u not in known for u in contact_users))
            )
            rows.append({
                "dialog": dialog.index,
                "call_id": dialog.call_id,
                "from": dialog.caller.uri,
                "from_user": from_user,
                "to": dialog.callee.uri,
                "to_user": to_user,
                "pai": ", ".join(p.raw for p in dialog.pai) or "-",
                "pai_users": pai_users,
                "auth": ", ".join(auth_users) or "-",
                "contact": ", ".join(contact_users) or "-",
                "request_uris": dialog.request_uris,
                "mismatch": mismatch,
            })
        return rows

    def stats(self) -> dict[str, object]:
        self.finalize()
        return {
            "source": self.source,
            "packets": self.packets,
            "sip": self.sip_packets,
            "rtp": self.rtp_packets,
            "other": self.other_packets,
            "dialogs": len(self.dialogs),
            "streams": len(self.rtp_streams),
            "start": self.start_time,
            "end": self.end_time,
            "duration": round((self.end_time or 0) - (self.start_time or 0), 2),
        }

    def to_json(self) -> str:
        self.finalize()
        data = {
            "stats": self.stats(),
            "dialogs": [d.to_dict() for d in self.ordered_dialogs()],
            "streams": [
                {"index": i, "dialog": s.dialog_id, **s.stats(),
                 "src": s.src, "src_port": s.src_port, "dst": s.dst,
                 "dst_port": s.dst_port, "codec": s.codec}
                for i, s in enumerate(self.ordered_streams(), 1)
            ],
        }
        return json.dumps(data, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Helpers used by the UI
# ---------------------------------------------------------------------------

def sdp_endpoints(dialog: SipDialog) -> list[tuple[str, str, int]]:
    result = []
    for label, party in (("caller", dialog.caller), ("callee", dialog.callee)):
        if party.media_ip and party.media_port:
            result.append((label, party.media_ip, party.media_port))
    return result


def identity_rows_for_display(state: CaptureState) -> list[list[str]]:
    rows = []
    for row in state.identities():
        flags = []
        if row["pai_users"]:
            flags.append("PAI")
        if row["auth"] != "-":
            flags.append("AUTH")
        if row["contact"] != "-":
            flags.append("CONTACT")
        rows.append([
            str(row["dialog"]),
            short(str(row["from"]), 30),
            str(row["pai"]),
            str(row["auth"]),
            str(row["contact"]),
            ",".join(flags) or "-",
            "!" if row["mismatch"] else "ok",
        ])
    return rows
