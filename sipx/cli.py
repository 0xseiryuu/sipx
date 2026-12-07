"""SIPX command line and interactive shell."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from . import __version__
from . import actions
from . import enumeration
from . import explain
from . import leak
from . import session
from . import ui
from .capture import (
    load_pcap,
    local_interfaces,
    sniff_local,
    sniff_remote,
    write_sip_pcap,
)
from .config import Config, ROOT
from .actions import dialog_pbx_host
from .crack import crack_hashes, load_hashes
from .dialogs import CaptureState, SipDialog
from .digest import (
    HASHCAT_MODE,
    DigestRecord,
    collect_digest_records,
    hashcat_line,
)
from .sipmsg import parse_sip, short
from .rtp import RtpPacket, RtpStream
from .ui import C


COMMANDS = [
    ("interfaces", "list local network interfaces"),
    ("sniff", "live capture (--remote for the Asterisk VM)"),
    ("monitor", "live monitoring, SIP exchange selection, and actions"),
    ("interact", "select an exchange from a capture and take action"),
    ("load", "load a pcap/pcapng file"),
    ("dialogs", "list calls and registrations"),
    ("show", "show SIP exchange details, timeline, and headers"),
    ("streams", "list RTP streams and statistics"),
    ("audio", "decode a G.711 stream to WAV"),
    ("rtp", "RTP injection (tone/WAV/DTMF/replay)"),
    ("identities", "From / PAI / Authorization / Contact report"),
    ("hashcat", "captured Digest authentication -> Hashcat mode 11400"),
    ("digest-crack", "crack Hashcat $sip$ records with a wordlist"),
    ("methods", "enumerate SIP methods and compare auth behavior"),
    ("extensions", "enumerate extensions with INVITE (default) or OPTIONS"),
    ("wizard", "interactively build and send a packet"),
    ("options", "OPTIONS probe (optional Digest authentication)"),
    ("register", "REGISTER / deregistration"),
    ("invite", "start a call, optionally CANCEL/BYE"),
    ("digest-leak", "active Digest leak test (407 challenge on BYE)"),
    ("bye", "end a captured call early"),
    ("cancel", "CANCEL a captured pending INVITE"),
    ("message", "MESSAGE"),
    ("refer", "REFER within a call"),
    ("request", "send a generic SIP method"),
    ("auth-check", "test Digest authentication"),
    ("demo", "load a sample pcap"),
    ("save-pcap", "save SIP messages as pcap"),
    ("stats", "statistics for the current capture"),
    ("config", "configuration"),
    ("help", "show this help"),
    ("explain", "toggle build reports"),
    ("exit", "exit the shell"),
]


# ---------------------------------------------------------------------------
# Context / helpers
# ---------------------------------------------------------------------------

@dataclass
class Context:
    config: Config
    state: CaptureState | None = None
    verbose: bool = False
    last: actions.SendResult | None = None
    parser: argparse.ArgumentParser | None = None
    captures_dir: Path = ROOT / "captures"
    explain: bool = True
    last_report: explain.BuildReport | None = None
    capture_iface: str | None = None

    def require_state(self) -> CaptureState:
        if self.state is None:
            raise CliError("No capture is loaded. Run 'sniff' or 'load <file.pcap>'.")
        self.state.finalize()
        return self.state


class CliError(RuntimeError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise CliError(message)


def _print_error(message: object) -> None:
    print(C.red("ERROR: ") + str(message))


def _print_ok(message: object) -> None:
    print(C.green("OK: ") + str(message))


def _print_warn(message: object) -> None:
    print(C.yellow("WARNING: ") + str(message))


def _print_hint(message: object) -> None:
    print(C.grey("  " + str(message)))


def _split_args(line: str) -> list[str]:
    """Split a shell line while keeping Windows backslashes intact."""
    tokens: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in line:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            current.append(ch)
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            else:
                current.append(ch)
            continue
        if ch in ('"', "'"):
            quote = ch
            continue
        if ch.isspace():
            if current:
                tokens.append("".join(current))
                current = []
            continue
        current.append(ch)
    if current:
        tokens.append("".join(current))
    if quote:
        raise CliError("Unterminated quote.")
    return tokens


def _resolve_dialog(ctx: Context, index: int) -> SipDialog:
    state = ctx.require_state()
    dialog = state.dialog_by_index(index)
    if dialog is None:
        available = ", ".join(str(d.index) for d in state.ordered_dialogs()) or "none"
        raise CliError(f"SIP exchange #{index} does not exist. Available: {available}")
    return dialog


def _resolve_credentials(ctx: Context, args, default_user: str,
                         *, prompt: bool = True) -> actions.Credentials | None:
    if getattr(args, "no_auth", False):
        return None
    username = default_user
    password = getattr(args, "password", None)
    auth = getattr(args, "auth", None)
    if auth:
        if ":" in auth:
            username, password = auth.split(":", 1)
        else:
            username = auth
    if password is None and getattr(args, "password_stdin", False):
        # Read one line from stdin so scripts can pipe the secret without
        # putting it into the process arguments or shell history.
        try:
            password = sys.stdin.readline().rstrip("\r\n") or None
        except (OSError, KeyboardInterrupt):
            password = None
    if password is None:
        password = ctx.config.password_for(username)
    if password is None and prompt and not getattr(args, "dry_run", False):
        try:
            password = ui.ask_password(f"SIP password for {username}: ")
        except (EOFError, KeyboardInterrupt, OSError):
            password = None
    if password is None:
        return None
    return actions.Credentials(username=username, password=password)


def _resolve_pai(args, default_uri: str | None) -> str | None:
    value = getattr(args, "pai", None)
    if value and value.lower() == "auto":
        return default_uri
    return value


def _save_result(ctx: Context, args, result: actions.SendResult) -> None:
    path = getattr(args, "save_pcap", None)
    if not path:
        return
    if not result.sent:
        _print_warn("No packets were sent; the pcap was not saved.")
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    write_sip_pcap(target, result.sent)
    _print_ok(f"Sent traffic saved: {target}")


def _finish(ctx: Context, args, result: actions.SendResult) -> None:
    report = ctx.last_report if ctx.explain else None
    if report is not None:
        print(explain.render_report(report))
        print()
    ui.print_result(result, show_request=report is None)
    ctx.last = result
    ctx.last_report = None
    _save_result(ctx, args, result)


def _need_host(ctx: Context, args) -> str:
    """Return an explicit target host; prompt once if none is configured."""
    host = getattr(args, "host", None) or ctx.config.host
    if host:
        return host
    if ctx.state is not None:
        for dialog in ctx.state.ordered_dialogs():
            for candidate in dialog.pbx_hosts:
                if candidate:
                    ctx.config.data.setdefault("lab", {})["host"] = candidate
                    print(C.grey(f"  (target host from capture: {candidate})"))
                    return candidate
    try:
        host = ui.ask("Target host (IP/FQDN, Enter = cancel)", default="",
                      allow_empty=True)
    except (EOFError, KeyboardInterrupt):
        host = ""
    if not host:
        raise CliError("Target host is missing. Specify --host or configure "
                       "lab.host in sipx.json.")
    ctx.config.data.setdefault("lab", {})["host"] = host
    return host


def _need_user(ctx: Context, args) -> str:
    """Return a SIP user; prompt if the configuration has none."""
    auth = getattr(args, "auth", None)
    auth_user = auth.split(":", 1)[0] if auth else None
    user = getattr(args, "user", None) or getattr(args, "from_user", None) \
        or auth_user or ctx.config.user
    if user:
        return user
    try:
        user = ui.ask("SIP user (account name, Enter = cancel)", default="",
                      allow_empty=True)
    except (EOFError, KeyboardInterrupt):
        user = ""
    if not user:
        raise CliError("SIP user is missing. Specify --user or configure "
                       "lab.user in sipx.json.")
    ctx.config.data.setdefault("lab", {})["user"] = user
    return user


def _timestamp(t: float) -> str:
    if not t:
        return "-"
    return time.strftime("%H:%M:%S", time.localtime(t))


# ---------------------------------------------------------------------------
# Educational build reports
# ---------------------------------------------------------------------------

def _hdr(request: str | None, name: str) -> str | None:
    msg = parse_sip(request) if request else None
    return msg.get(name) if msg else None


def _start_uri(request: str | None) -> str:
    msg = parse_sip(request) if request else None
    return (msg.uri if msg else "") or "-"


def _party_identity(party) -> str:
    tag = f";tag={party.tag}" if party.tag else ""
    return f"<{party.uri}>{tag}"


def _auth_origin(ctx: Context, args) -> str:
    if getattr(args, "auth", None):
        return "user input (--auth)"
    if getattr(args, "password", None):
        return "user input (--password)"
    if getattr(args, "password_stdin", False):
        return "stdin (--password-stdin)"
    if os.environ.get("SIPX_PASSWORD"):
        return "environment (SIPX_PASSWORD)"
    if ctx.config.account(getattr(args, "user", None) or ctx.config.user):
        return "sipx.json accounts"
    if getattr(args, "dry_run", False):
        return "not provided (dry-run)"
    return "not provided"


def _capture_input(ctx: Context, dialog=None, stream=None) -> str:
    if ctx.state is None:
        return "new request (no capture)"
    source = str(ctx.state.source)
    parts = []
    if dialog is not None:
        parts.append(f"dialog #{dialog.index}, state={dialog.state}, "
                     f"{len(dialog.messages)} SIP messages")
    if stream is not None:
        parts.append(f"RTP stream SSRC=0x{stream.ssrc:08x}, "
                     f"{stream.count} packets")
    detail = "; ".join(parts) or "new request (no captured dialog)"
    return f"{detail} from {source}"


def _identity_injection_rows(args, result, rows: list[explain.BuildRow],
                             flags: dict[str, str]) -> None:
    for header in ("P-Asserted-Identity", "Remote-Party-ID", "Privacy"):
        value = _hdr(result.request, header)
        if value:
            rows.append(explain.BuildRow(header, "injected by SIPX", value, "added"))
            flags[header.lower()] = "added"
    for item in getattr(args, "header", []) or []:
        if ":" in item:
            name = item.split(":", 1)[0].strip()
            value = _hdr(result.request, name)
            if value:
                rows.append(explain.BuildRow(name, "extra header (--header)",
                                             value, "added"))
                flags[name.lower()] = "added"


def _report_options(ctx: Context, args, result: actions.SendResult) -> explain.BuildReport:
    host = args.host or ctx.config.host
    port = args.port or ctx.config.port
    user = args.user or ctx.config.user or "-"
    rows = [
        explain.BuildRow("Method", "generated", "OPTIONS", "generated"),
        explain.BuildRow("Call-ID", "generated by SIPX", _hdr(result.request, "Call-ID") or "-"),
        explain.BuildRow("From", "user/config", _hdr(result.request, "From") or "-"),
        explain.BuildRow("To", "user/config", _hdr(result.request, "To") or "-"),
        explain.BuildRow("Request-URI", "target", _start_uri(result.request)),
        explain.BuildRow("Target", "CLI/config", f"{host}:{port}"),
        explain.BuildRow("Contact", "generated local socket",
                         _hdr(result.request, "Contact") or "-"),
        explain.BuildRow("Digest account", _auth_origin(ctx, args), user),
    ]
    flags: dict[str, str] = {}
    _identity_injection_rows(args, result, rows, flags)
    notes = ["In a live test, a 401/407 challenge may trigger one Digest "
             "retry when credentials are available."]
    if args.dry_run:
        notes = ["Dry-run: no SIP request was sent, so there is no server response "
                 "or Digest authentication result."]
    return explain.BuildReport(
        action="OPTIONS - capability probe",
        summary="Build an OPTIONS request to probe capabilities; a live test "
                "can also verify Digest authentication.",
        input=_capture_input(ctx),
        rows=rows, header_flags=flags, request=result.request,
        request_title="OPTIONS request (generated)",
        notes=notes,
    )


def _report_register(ctx: Context, args, result: actions.SendResult) -> explain.BuildReport:
    host = args.host or ctx.config.host
    port = args.port or ctx.config.port
    user = args.user or ctx.config.user or "-"
    expires = 0 if args.deregister else args.expires
    rows = [
        explain.BuildRow("Method", "generated", "REGISTER", "generated"),
        explain.BuildRow("Call-ID", "generated by SIPX", _hdr(result.request, "Call-ID") or "-"),
        explain.BuildRow("From", "user/config", _hdr(result.request, "From") or "-"),
        explain.BuildRow("To", "user/config", _hdr(result.request, "To") or "-"),
        explain.BuildRow("Request-URI", "target", _start_uri(result.request)),
        explain.BuildRow("Target", "CLI/config", f"{host}:{port}"),
        explain.BuildRow("Contact", "--contact or generated", _hdr(result.request, "Contact") or "-"),
        explain.BuildRow("Expires", "user input", str(expires)),
        explain.BuildRow("Digest account", _auth_origin(ctx, args), user),
    ]
    flags: dict[str, str] = {}
    _identity_injection_rows(args, result, rows, flags)
    notes = []
    if expires == 0:
        notes.append("Expires: 0 requests removal of the contact binding; "
                     "the registrar must accept the request.")
    else:
        notes.append("Asterisk max_contacts=1/remove_existing=yes may replace "
                     "an existing contact for the same account.")
    return explain.BuildReport(
        action="REGISTER - contact binding",
        summary="Build a REGISTER request to create, refresh or remove a SIP "
                "contact binding; the registrar determines whether it is accepted.",
        input=_capture_input(ctx),
        rows=rows, header_flags=flags, request=result.request,
        request_title="REGISTER request (generated)",
        notes=notes,
    )


def _report_invite(ctx: Context, args, result: actions.CallResult,
                   rtp_stream=None, duration: float = 0.0) -> explain.BuildReport:
    host = args.host or ctx.config.host
    port = args.port or ctx.config.port
    from_user = args.from_user or ctx.config.user
    domain = args.domain or ctx.config.domain
    from_header = _hdr(result.request, "From") or "-"
    auth_origin = _auth_origin(ctx, args)
    if result.authenticated and auth_origin == "not provided":
        auth_origin = "interactive password prompt"
    rows = [
        explain.BuildRow("Method", "generated", "INVITE", "generated"),
        explain.BuildRow("Call-ID", "generated by SIPX", _hdr(result.request, "Call-ID") or "-"),
        explain.BuildRow("From", "user input (--from-user/--from-display)", from_header),
        explain.BuildRow("To", "user input (--ext)", _hdr(result.request, "To") or "-"),
        explain.BuildRow("Request-URI", "target", _start_uri(result.request)),
        explain.BuildRow("Target", "CLI/config", f"{host}:{port}"),
        explain.BuildRow("INVITE timeout", "--timeout / interactive input",
                         f"{args.timeout:g}s"),
        explain.BuildRow("Contact", "generated local socket", _hdr(result.request, "Contact") or "-"),
        explain.BuildRow("Digest account", auth_origin,
                         ctx.config.user or "-"),
        explain.BuildRow("SDP", "generated by SIPX",
                         "omitted (--no-sdp)" if args.no_sdp else
                         "RTP port + codec + telephone-event (if DTMF)"),
    ]
    flags: dict[str, str] = {}
    baseline_user = ctx.config.user
    if from_user != baseline_user or getattr(args, "from_display", None):
        rows[2].change = "changed"
        rows[2].old = (f"<sip:{baseline_user}@{domain}>" if baseline_user
                       else "(no configured account)")
        flags["from"] = "changed"
    if rtp_stream is not None:
        rtp_source = (f"captured RTP stream #{args.rtp_stream} "
                      f"(SSRC=0x{rtp_stream.ssrc:08x}, {rtp_stream.count} pkts)")
        rtp_change = "added"
    elif getattr(args, "rtp_wav", None):
        rtp_source, rtp_change = f"WAV {args.rtp_wav}", "added"
    elif getattr(args, "rtp_tone", None) is not None:
        rtp_source, rtp_change = f"tone {args.rtp_tone:g} Hz", "added"
    elif getattr(args, "dtmf", None):
        rtp_source, rtp_change = f"DTMF {args.dtmf}", "added"
    else:
        rtp_source, rtp_change = "silence (default)", ""
    if not args.no_sdp:
        rows.append(explain.BuildRow("RTP source", "capture/user input", rtp_source,
                                     rtp_change))
        rows.append(explain.BuildRow("RTP codec", "user input",
                                     "PCMU (PT 0)" if args.payload == 0 else "PCMA (PT 8)"))
        if duration > 0:
            rows.append(explain.BuildRow("Media duration", "user input",
                                         f"{duration:g}s"))
        if args.record:
            rows.append(explain.BuildRow("Received audio WAV", "user input (--record)",
                                         args.record))
    _identity_injection_rows(args, result, rows, flags)
    notes = []
    if baseline_user and from_user != baseline_user:
        notes.append("Asterisk endpoint identification depends on configuration "
                     "(for example, From user, Digest username or source IP). "
                     "A changed From identity may be rejected or handled differently.")
    if args.no_sdp:
        notes.append("No SDP is included; this is a signaling-only INVITE.")
    elif args.record:
        notes.append("RTP recording starts after 200 OK and is saved only if packets arrive.")
    elif rtp_stream is not None:
        notes.append("In a live call, captured RTP payloads would be replayed "
                     "through the negotiated media socket.")
    elif rtp_source != "silence (default)":
        notes.append("In a live call, RTP would use the socket advertised in SDP, "
                     "with 20 ms frames (50 packets/s).")
    return explain.BuildReport(
        action="INVITE - new call / impersonation",
        summary="Build an INVITE for a new SIP call with optional Digest "
                "authentication, caller identity and RTP media.",
        input=_capture_input(ctx, stream=rtp_stream),
        rows=rows, header_flags=flags, request=result.request,
        request_title="INVITE request (generated)",
        notes=notes,
    )


def _report_bye(ctx: Context, args, dialog, result: actions.SendResult) -> explain.BuildReport:
    role = args.role
    sender = dialog.party_for_role(role)
    receiver = dialog.other_party(role)
    target = _target_from_extra(result, ctx)
    target_label = ("--peer contact" if args.peer else
                    "--ruri" if args.ruri else
                    "--host" if args.host else "config host (PBX)")
    flags: dict[str, str] = {}
    rows = [
        explain.BuildRow("Method", "generated", "BYE", "generated"),
        explain.BuildRow("Call-ID", "captured dialog", dialog.call_id, "captured"),
        explain.BuildRow("From", f"captured {role} identity",
                         _hdr(result.request, "From") or _party_identity(sender)),
        explain.BuildRow("To", "captured peer identity",
                         _hdr(result.request, "To") or _party_identity(receiver)),
        explain.BuildRow("CSeq", "captured CSeq + 1" if args.cseq is None
                         else "--cseq override",
                         _hdr(result.request, "CSeq") or "-",
                         "changed" if args.cseq is not None else "generated"),
        explain.BuildRow("Request-URI", "captured PBX target" if not args.ruri
                         else "--ruri override", _start_uri(result.request),
                         "changed" if args.ruri else "captured"),
        explain.BuildRow("Target", target_label, target[0]),
        explain.BuildRow("Digest account",
                         _auth_origin(ctx, args),
                         "-" if _auth_origin(ctx, args).startswith("not provided")
                         else (sender.user or ctx.config.user or "-")),
    ]
    if role == "callee":
        rows[2].change = "changed"
        rows[2].old = _party_identity(dialog.caller)
        rows[3].change = "changed"
        rows[3].old = _party_identity(dialog.callee)
        flags["from"] = "changed"
        flags["to"] = "changed"
    if args.cseq is not None:
        flags["cseq"] = "changed"
    if args.reason:
        rows.append(explain.BuildRow("Reason", "user input", args.reason, "added"))
        flags["reason"] = "added"
    _identity_injection_rows(args, result, rows, flags)
    return explain.BuildReport(
        action="BYE - premature call termination",
        summary="Terminate a captured call with an in-dialog BYE built from "
                "captured identifiers.",
        input=_capture_input(ctx, dialog=dialog),
        rows=rows, header_flags=flags, request=result.request,
        request_title=f"BYE request (role={role}, from capture)",
        notes=["BYE is matched by Call-ID, From tag, To tag and a higher CSeq. "
               "SIPX does not spoof the source IP."],
    )


def _report_cancel(ctx: Context, args, dialog, result: actions.SendResult) -> explain.BuildReport:
    invite = dialog.pending_invite or dialog.last_invite.get(args.role)
    target = _target_from_extra(result, ctx)
    target_label = "--host" if args.host else "captured INVITE destination"
    flags: dict[str, str] = {}
    rows = [
        explain.BuildRow("Method", "generated", "CANCEL", "generated"),
        explain.BuildRow("Call-ID", "captured INVITE", dialog.call_id, "reused"),
        explain.BuildRow("From", "captured INVITE",
                         _hdr(result.request, "From") or "-", "reused"),
        explain.BuildRow("To", "captured INVITE / provisional response",
                         _hdr(result.request, "To") or "-"),
        explain.BuildRow("CSeq", "captured INVITE (same number)",
                         _hdr(result.request, "CSeq") or "-", "reused"),
        explain.BuildRow("Via branch", "captured INVITE (must match)",
                         _hdr(result.request, "Via") or "-", "reused"),
        explain.BuildRow("Request-URI", "captured INVITE",
                         _start_uri(result.request), "reused"),
        explain.BuildRow("Target", target_label, target[0]),
    ]
    flags["via"] = "reused"
    _identity_injection_rows(args, result, rows, flags)
    if invite is not None:
        rows.append(explain.BuildRow("Original INVITE CSeq",
                                     "captured", str(invite.cseq or "-")))
    return explain.BuildReport(
        action="CANCEL - abort pending INVITE",
        summary="Cancel a pending INVITE transaction while it is ringing.",
        input=_capture_input(ctx, dialog=dialog),
        rows=rows, header_flags=flags, request=result.request,
        request_title=f"CANCEL request (role={args.role})",
        notes=["CANCEL must reuse the INVITE branch and the same CSeq; "
               "otherwise Asterisk replies 481."],
    )


def _target_from_extra(result: actions.SendResult, ctx: Context) -> tuple[str, str]:
    extra = getattr(result, "extra", {}) or {}
    target = str(extra.get("target") or "")
    if target:
        return target, "result / dialog target"
    return f"{ctx.config.host}:{ctx.config.port}", "config/lab"


def _report_dialog_request(ctx: Context, args, dialog, result: actions.SendResult,
                           action: str, summary: str) -> explain.BuildReport:
    role = getattr(args, "role", "caller")
    sender = dialog.party_for_role(role)
    receiver = dialog.other_party(role)
    host = args.host or ctx.config.host
    port = args.port or ctx.config.port
    flags: dict[str, str] = {}
    cseq_override = getattr(args, "cseq", None) is not None
    dialog_host = dialog_pbx_host(dialog, "")
    rows = [
        explain.BuildRow("Method", "generated", result.method, "generated"),
        explain.BuildRow("Call-ID", "captured dialog", dialog.call_id, "captured"),
        explain.BuildRow("From", f"captured {role} identity",
                         _hdr(result.request, "From") or _party_identity(sender)),
        explain.BuildRow("To", "captured peer identity",
                         _hdr(result.request, "To") or _party_identity(receiver)),
        explain.BuildRow("CSeq", "user override (--cseq)" if cseq_override
                         else "captured CSeq + 1",
                         _hdr(result.request, "CSeq") or "-",
                         "changed" if cseq_override else "generated"),
        explain.BuildRow("Request-URI", "dialog target", _start_uri(result.request)),
        explain.BuildRow("Target", "CLI/config" if host else "captured dialog",
                         f"{host or dialog_host}:{port}"),
        explain.BuildRow("Digest account", _auth_origin(ctx, args),
                         sender.user or ctx.config.user or "-"),
    ]
    if cseq_override:
        flags["cseq"] = "changed"
    if result.method == "REFER":
        value = _hdr(result.request, "Refer-To")
        if value:
            rows.append(explain.BuildRow("Refer-To", "user input", value, "added"))
        flags["refer-to"] = "added"
    if result.method == "MESSAGE":
        message = parse_sip(result.request)
        body = (message.body.decode("utf-8", "replace")
                if message is not None else "")
        rows.append(explain.BuildRow("Body", "user input/file",
                                     short(body, 60) or "-"))
        rows.append(explain.BuildRow("Content-Type", "generated",
                                     _hdr(result.request, "Content-Type")
                                     or "text/plain"))
    _identity_injection_rows(args, result, rows, flags)
    return explain.BuildReport(
        action=action,
        summary=summary,
        input=_capture_input(ctx, dialog=dialog),
        rows=rows, header_flags=flags, request=result.request,
        request_title=f"{result.method} request (in-dialog)",
        notes=["The request uses the captured Call-ID and tags; its next "
               "CSeq is derived from the captured exchange."],
    )


def _report_new_transaction(ctx: Context, args, result: actions.SendResult,
                            action: str, summary: str) -> explain.BuildReport:
    host = args.host or ctx.config.host
    port = args.port or ctx.config.port
    rows = [
        explain.BuildRow("Method", "generated", result.method, "generated"),
        explain.BuildRow("Call-ID", "generated by SIPX",
                         _hdr(result.request, "Call-ID") or "-"),
        explain.BuildRow("From", "user/config", _hdr(result.request, "From") or "-"),
        explain.BuildRow("To", "user input", _hdr(result.request, "To") or "-"),
        explain.BuildRow("Request-URI", "target", _start_uri(result.request)),
        explain.BuildRow("Target", "CLI/config", f"{host}:{port}"),
        explain.BuildRow("Contact", "generated local socket",
                         _hdr(result.request, "Contact") or "-"),
        explain.BuildRow("Digest account", _auth_origin(ctx, args),
                         getattr(args, "from_user", None) or ctx.config.user),
    ]
    flags: dict[str, str] = {}
    _identity_injection_rows(args, result, rows, flags)
    if result.method == "MESSAGE":
        message = parse_sip(result.request)
        body = (message.body.decode("utf-8", "replace")
                if message is not None else "")
        rows.append(explain.BuildRow("Body", "user input/file",
                                     short(body, 60) or "-"))
        rows.append(explain.BuildRow("Content-Type", "generated",
                                     _hdr(result.request, "Content-Type")
                                     or "text/plain"))
    return explain.BuildReport(
        action=action, summary=summary, input=_capture_input(ctx),
        rows=rows, header_flags=flags, request=result.request,
        request_title=f"{result.method} request (new transaction)",
        notes=["This request is not part of a captured dialog; SIPX generates "
               "a new Call-ID, From tag and Contact."],
    )


def _report_rtp(ctx: Context, args, result: actions.RtpSendResult,
                dialog=None, stream=None) -> explain.BuildReport:
    source_detail = result.source
    spoofed = getattr(args, "spoof_stream", None) is not None
    network_iface = getattr(args, "inject_iface", None) if spoofed else None
    if getattr(args, "target_origin", None):
        target_origin = args.target_origin
    elif getattr(args, "target", None):
        target_origin = "user input (--target)"
    elif dialog is not None:
        target_origin = f"captured dialog #{args.dialog} media endpoint"
    elif stream is not None and not getattr(args, "host", None) \
            and not getattr(args, "port", 0):
        target_origin = f"captured stream #{args.stream} destination"
    elif getattr(args, "host", None) or getattr(args, "port", 0):
        target_origin = "CLI --host/--port"
    else:
        target_origin = "resolved"
    rows = [
        explain.BuildRow("Transport", "generated",
                         ("Npcap network / forged IP, UDP, RTP" if network_iface
                          else "Npcap loopback / forged IP, UDP, RTP") if spoofed
                         else "UDP / RTP", "generated"),
        explain.BuildRow("Target", target_origin, result.target),
        *([explain.BuildRow("Output interface", "user input / route",
                            getattr(args, "inject_iface_label", network_iface))]
          if network_iface else []),
        *([explain.BuildRow("Source endpoint", "captured RTP stream",
                            f"{args.selected_stream.src}:{args.selected_stream.src_port}")]
          if spoofed else []),
        explain.BuildRow("Payload source", "user input/capture", source_detail),
        explain.BuildRow("RTP header", "generated",
                         "V=2, PT, sequence, timestamp, SSRC"),
        explain.BuildRow("SSRC", "capture or generated", f"0x{result.ssrc:08x}"),
        explain.BuildRow("Packetization", "fixed", "160 samples = 20 ms"),
        *([explain.BuildRow(
            "Last audio packet",
            getattr(args, "spoof_reference_origin", "stored capture"),
            (f"seq={args.spoof_reference_seq} "
             f"ts={args.spoof_reference_timestamp} "
             f"age={args.spoof_reference_age:.1f}s"))]
          if spoofed else []),
        explain.BuildRow("Packets planned" if result.dry_run else
                         "Packets submitted" if spoofed else "Packets sent",
                         "result", str(result.packets)),
    ]
    extra = []
    if result.sent:
        first = result.sent[0][5]
        from .rtp import parse_rtp
        packet = parse_rtp(first)
        if packet:
            extra.append(ui.C.grey(
                f"First packet: PT={packet.payload_type} "
                f"seq={packet.sequence} ts={packet.timestamp} "
                f"SSRC=0x{packet.ssrc:08x} payload={len(packet.payload)}B"))
    if spoofed:
        notes = [
            "Npcap submitted packets with the captured source IP:port. "
            "This does not prove that the receiver received or played them.",
            "SSRC is reused. RTP sequence/timestamp are estimated from the "
            "last captured audio packet and elapsed time; a longer gap makes "
            "the estimate less reliable. The call must still be active.",
            "The original source is still sending, so packets may collide "
            "or be ignored.",
        ]
        if network_iface:
            notes.append("Packets leave through the routed adapter. A VPN, "
                         "firewall or receiver may reject the forged source.")
        if getattr(args, "live_ref", False):
            notes.append("A short live capture refreshed the RTP reference "
                         "immediately before packet construction.")
    else:
        notes = [
            "RTP is a raw UDP stream; SIP signaling is not required for this command.",
            "A target that enforces the negotiated source IP/port may drop packets "
            "sent from a new socket. In-call injection via 'invite' uses the "
            "negotiated media socket.",
        ]
    input_text = (_capture_input(ctx, dialog=dialog,
                                 stream=stream or getattr(args, "selected_stream", None))
                  if ctx.state is not None else
                  "no capture (target and media from CLI)")
    return explain.BuildReport(
        action="RTP injection - media send/replay",
        summary="Send RTP media from a WAV file, generated tone, DTMF events, "
                "captured stream or silence.",
        input=input_text,
        rows=rows, notes=notes, extra_lines=extra,
    )


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def add_send_args(p: argparse.ArgumentParser, *, auth: bool = True,
                  allow_no_auth: bool = True) -> None:
    if auth:
        p.add_argument("--auth", metavar="USER[:PASSWORD]",
                       help="Digest username; a password may follow a colon")
        p.add_argument("--password", help="Digest password (prefer SIPX_PASSWORD, stdin, or a prompt)")
        p.add_argument("--password-stdin", action="store_true",
                       help="read the password from the first line of stdin")
        if allow_no_auth:
            p.add_argument("--no-auth", action="store_true",
                           help="send without Authorization")
    p.add_argument("--dry-run", action="store_true",
                   help="build and display the request without sending SIP packets")
    p.add_argument("--user-agent", default=None, help="User-Agent header value")
    p.add_argument("--timeout", type=float, default=6.0,
                   help="response timeout in seconds")
    p.add_argument("--header", action="append", default=[],
                   help="extra header, e.g. 'X-Test: 1' (repeatable)")
    p.add_argument("--save-pcap", metavar="FILE", help="save sent SIP messages")


def add_target_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--host", default=None, help="IP/FQDN (defaults to the configured host)")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--domain", default=None, help="SIP domain/realm")


def add_pai_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--pai", default=None,
                   help="P-Asserted-Identity: 'auto', a number, or a full URI")
    p.add_argument("--pai-display", default=None, help="display name for PAI")
    p.add_argument("--rpid", default=None, help="Remote-Party-ID (number/URI)")
    p.add_argument("--privacy", default=None, help="Privacy header, e.g. none")


def build_parser() -> Parser:
    parser = Parser(
        prog="sipx",
        description="SIPX - SIP/RTP capture, analysis and crafting console (authorized lab only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Running without arguments opens the interactive shell.",
    )
    parser.add_argument("--version", action="version", version=f"SIPX {__version__}")
    parser.add_argument("--config", default=None, help="path to sipx.json")
    parser.add_argument("--pcap", default=None, help="load a pcap at startup")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--no-explain", action="store_true",
                        help="disable build reports")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--lab-host", default=None)
    parser.add_argument("--lab-port", type=int, default=None)
    parser.add_argument("--lab-domain", default=None)
    parser.add_argument("--lab-user", default=None)

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("shell", help="interactive shell")
    p.set_defaults(func=cmd_shell)

    p = sub.add_parser("interfaces", help="list local interfaces")
    p.set_defaults(func=cmd_interfaces)

    p = sub.add_parser("sniff", help="capture live traffic")
    p.add_argument("--remote", action="store_true", help="run tcpdump on the Asterisk VM over SSH")
    p.add_argument("--ssh", default=None, help="e.g. user@host or host:port")
    p.add_argument("--key", default=None, help="SSH key (plink .ppk or OpenSSH)")
    p.add_argument("--ssh-password", default=None, help="password for plink (not saved)")
    p.add_argument("--plink", default=None)
    p.add_argument("--iface", default=None, help="local interface")
    p.add_argument("--remote-iface", default=None, help="interface on the VM (default: ens3/any)")
    p.add_argument("--no-sudo", action="store_true")
    p.add_argument("--bpf", "--filter", dest="bpf", default=None, help="BPF filter (default udp)")
    p.add_argument("--signaling-only", action="store_true",
                   help="capture only SIP ports 5060/5061")
    p.add_argument("--count", type=int, default=0, help="packet count (0 = unlimited)")
    p.add_argument("--timeout", type=float, default=None, help="seconds")
    p.add_argument("--save", default=None, help="save capture as pcap/pcapng")
    p.add_argument("--append", action="store_true",
                   help="append to an existing pcap instead of overwriting it")
    p.add_argument("--no-rtp", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_sniff)

    p = sub.add_parser("monitor", help="live monitoring and SIP exchange selection")
    p.add_argument("--local", action="store_true",
                   help="capture locally (default: remote on the VM)")
    p.add_argument("--ssh", default=None)
    p.add_argument("--key", default=None)
    p.add_argument("--ssh-password", default=None)
    p.add_argument("--plink", default=None)
    p.add_argument("--iface", default=None)
    p.add_argument("--remote-iface", default=None)
    p.add_argument("--no-sudo", action="store_true")
    p.add_argument("--bpf", "--filter", dest="bpf", default=None)
    p.add_argument("--signaling-only", action="store_true")
    p.add_argument("--count", type=int, default=0)
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--save", default=None)
    p.add_argument("--no-rtp", action="store_true")
    p.add_argument("--no-clear", action="store_true")
    p.add_argument("--fallback-local", action="store_true",
                   help="try local capture if remote capture fails (e.g. SSH)")
    p.set_defaults(func=cmd_monitor)

    p = sub.add_parser("interact", help="select a captured SIP exchange and take action")
    p.set_defaults(func=cmd_interact)

    p = sub.add_parser("load", help="load a pcap")
    p.add_argument("file")
    p.add_argument("--no-rtp", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_load)

    p = sub.add_parser("dialogs", help="list calls and registrations")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_dialogs)

    p = sub.add_parser("show", help="show call or registration details")
    p.add_argument("dialog", type=int)
    p.add_argument("--raw", action="store_true", help="show complete SIP messages")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("streams", help="list RTP streams")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_streams)

    p = sub.add_parser("audio", help="decode an RTP stream to WAV")
    p.add_argument("stream", type=int)
    p.add_argument("--out", default=None)
    p.add_argument("--max-seconds", type=float, default=None)
    p.set_defaults(func=cmd_audio)

    p = sub.add_parser("rtp", help="RTP injection (tone/WAV/DTMF/replay)")
    p.add_argument("--target", default=None, help="target IP:PORT")
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--dialog", type=int, default=None,
                   help="use the other party's media address from a call")
    p.add_argument("--stream", type=int, default=None,
                   help="replay a captured RTP stream")
    p.add_argument("--spoof-stream", type=int, default=None,
                   help="reuse source IP:port and RTP state of a captured active call")
    p.add_argument("--inject-iface", default=None,
                   help="Npcap network adapter for --spoof-stream; omit for local loopback")
    p.add_argument("--live-ref", action="store_true",
                   help="capture current RTP just before injection")
    p.add_argument("--live-iface", default=None,
                   help="interface for --live-ref; default is the previous sniff interface or route to source")
    p.add_argument("--as", dest="role", choices=("caller", "callee"),
                   default="caller")
    p.add_argument("--wav", default=None, help="WAV file (G.711)")
    p.add_argument("--tone", type=float, default=None, metavar="HZ",
                   help="generate a tone at the given frequency in Hz")
    p.add_argument("--dtmf", default=None, help="DTMF digits (0-9*#ABCD)")
    p.add_argument("--silence", action="store_true", help="send silent RTP")
    p.add_argument("--payload", type=int, choices=(0, 8), default=None,
                   help="G.711 codec: 0=PCMU, 8=PCMA")
    p.add_argument("--telephone-event-pt", type=int, default=101)
    p.add_argument("--duration", type=float, default=None,
                   help="total transmission time in seconds")
    p.add_argument("--loop", action="store_true", help="repeat the source")
    p.add_argument("--fast", action="store_true",
                   help="send without 20 ms pacing")
    p.add_argument("--ssrc", default=None, help="SSRC in hexadecimal or decimal")
    p.add_argument("--seq", type=int, default=0)
    p.add_argument("--timestamp", type=int, default=0)
    p.add_argument("--save-pcap", default=None)
    p.add_argument("--dry-run", action="store_true",
                   help="show the RTP packet plan without sending RTP packets")
    p.set_defaults(func=cmd_rtp)

    p = sub.add_parser("identities", help="identity report")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_identities)

    p = sub.add_parser(
        "hashcat", aliases=["digest-hash"],
        help="build Hashcat mode 11400 records from captured Digest auth")
    p.add_argument("--dialog", type=int, default=None,
                   help="only this SIP exchange number")
    p.add_argument("--unconfirmed", action="store_true",
                   help="include authenticated requests without a 2xx response")
    p.add_argument("--all-records", action="store_true",
                   help="emit every record, even when Hashcat can crack only "
                        "one nonce per username/realm salt")
    p.add_argument("--index", type=int, default=None,
                   help="select one record (1-based)")
    p.add_argument("--out", default=None,
                   help="write Hashcat records to this file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_hashcat)

    p = sub.add_parser(
        "digest-crack", aliases=["digest_crack", "crack"],
        help="crack Hashcat mode 11400 ($sip$) records with a wordlist")
    p.add_argument("--hash", required=True, metavar="FILE|HASH",
                   help="$sip$ file or one literal $sip$ line")
    p.add_argument("--wordlist", required=True, metavar="FILE",
                   help="dictionary with one candidate password per line")
    p.add_argument("--max-candidates", type=int, default=None, metavar="N",
                   help="stop after N candidates")
    p.add_argument("--out", default=None,
                   help="write found user:password lines to this file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--quiet", action="store_true",
                   help="suppress the progress line")
    p.set_defaults(func=cmd_digest_crack)

    p = sub.add_parser(
        "methods", aliases=["method-enum"],
        help="enumerate SIP methods and compare unauthenticated/authenticated "
             "responses")
    add_target_args(p)
    add_send_args(p)
    p.add_argument("--user", default=None, help="From user and Digest username")
    p.add_argument("--target", default=None,
                   help="target user/extension/URI for the method requests "
                        "(default: --user)")
    p.add_argument("--methods", default=None,
                   help="comma/space separated methods (default: OPTIONS Allow "
                        "plus common methods)")
    p.add_argument("--safe", action="store_true",
                   help="probe only methods without call/registration/message "
                        "side effects")
    p.add_argument("--yes", action="store_true",
                   help="confirm probing methods with possible side effects")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_methods)

    p = sub.add_parser(
        "extensions", aliases=["ext-enum"],
        help="enumerate extensions with INVITE (default) or OPTIONS")
    add_target_args(p)
    add_send_args(p)
    p.add_argument("--user", default=None, help="From user for the probe")
    p.add_argument("--start", type=int, default=100,
                   help="first extension in the range (default: 100)")
    p.add_argument("--end", type=int, default=999,
                   help="last extension in the range (default: 999)")
    p.add_argument("--extensions", default=None,
                   help="explicit list/ranges, e.g. '100,101,200-210'")
    p.add_argument("--method", type=str.upper, choices=("INVITE", "OPTIONS"),
                   default="INVITE",
                   help="probe method: INVITE (default, rings briefly) or "
                        "OPTIONS (quiet)")
    p.add_argument("--ring-wait", type=float, default=2.0,
                   help="seconds an INVITE may ring before CANCEL "
                        "(default: 2)")
    p.add_argument("--concurrency", type=int, default=4,
                   help="parallel probes (1-32, default: 4)")
    p.add_argument("--max", type=int, default=1000,
                   help="safety limit on the number of extensions (default: 1000)")
    p.add_argument("--all", action="store_true",
                   help="show 404/timeout rows too (default: interesting only)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_extensions)

    p = sub.add_parser("stats", help="capture statistics")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("wizard", help="interactive packet builder")
    p.set_defaults(func=cmd_wizard)

    p = sub.add_parser("options", help="OPTIONS")
    add_target_args(p)
    add_send_args(p)
    add_pai_args(p)
    p.add_argument("--user", default=None)
    p.set_defaults(func=cmd_options)

    p = sub.add_parser("register", help="REGISTER")
    add_target_args(p)
    add_send_args(p)
    add_pai_args(p)
    p.add_argument("--user", default=None, help="SIP account (default: user1)")
    p.add_argument("--expires", type=int, default=120,
                   help="contact lifetime in seconds (0 requests removal)")
    p.add_argument("--contact", default=None)
    p.add_argument("--deregister", action="store_true", help="Expires: 0")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("invite", help="start a call / spoof caller identity")
    add_target_args(p)
    add_send_args(p)
    add_pai_args(p)
    p.add_argument("--ext", required=True, help="target extension, e.g. 213")
    p.add_argument("--from-user", default=None, help="caller (number/URI)")
    p.add_argument("--from-display", default=None, help="Caller ID display name")
    p.add_argument("--duration", type=float, default=0.0,
                   help="seconds of media after 200 OK (0 = immediate BYE)")
    p.add_argument("--cancel-after", type=float, default=None,
                   help="send CANCEL if no 200 arrives within N seconds")
    p.add_argument("--no-sdp", action="store_true")
    p.add_argument("--payload", type=int, choices=(0, 8), default=0,
                   help="G.711 codec: 0=PCMU, 8=PCMA")
    p.add_argument("--record", default=None, help="save received RTP as WAV")
    p.add_argument("--rtp-wav", default=None,
                   help="send a WAV file as RTP (G.711)")
    p.add_argument("--rtp-tone", type=float, default=None, metavar="HZ",
                   help="generate and send a tone at the given frequency in Hz")
    p.add_argument("--dtmf", default=None,
                   help="send DTMF digits (0-9*#ABCD)")
    p.add_argument("--rtp-loop", action="store_true",
                   help="repeat WAV/tone/DTMF until --duration expires")
    p.add_argument("--rtp-stream", type=int, default=None,
                   help="replay a captured RTP stream from the loaded pcap")
    p.set_defaults(func=cmd_invite)

    p = sub.add_parser("digest-leak",
                       help="active SIP Digest leak test (407 challenge on BYE)")
    add_target_args(p)
    add_send_args(p)
    p.add_argument("--ext", required=True,
                   help="phone extension/number used in the To/Request-URI")
    p.add_argument("--from-user", default=None, help="caller (number/URI)")
    p.add_argument("--from-display", default=None, help="Caller ID display name")
    p.add_argument("--realm", default=None,
                   help="Digest realm (default: --domain or 'sipx')")
    p.add_argument("--challenge", type=int, choices=(401, 407), default=407,
                   help="challenge response code (default: 407)")
    p.add_argument("--wait", type=float, default=60.0,
                   help="seconds to wait for the phone to hang up (default: 60)")
    p.add_argument("--auth-wait", type=float, default=10.0,
                   help="seconds to wait for the authenticated BYE (default: 10)")
    p.add_argument("--nonce", default=None,
                   help="fixed challenge nonce (useful for tests)")
    p.add_argument("--hashcat-out", default=None,
                   help="write the Hashcat mode 11400 line to this file")
    p.add_argument("--pcap-out", default=None,
                   help="save the full SIP conversation as a pcap")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--yes", action="store_true",
                   help="confirm that the test may ring and change call state")
    p.set_defaults(func=cmd_digest_leak)

    p = sub.add_parser("bye", help="end a captured call")
    add_target_args(p)
    add_send_args(p)
    add_pai_args(p)
    p.add_argument("--dialog", type=int, required=True)
    p.add_argument("--as", dest="role", choices=("caller", "callee"), default="caller")
    p.add_argument("--reason", default=None, help="e.g. 'Q.850;cause=16'")
    p.add_argument("--ruri", default=None)
    p.add_argument("--peer", action="store_true", help="send directly to the peer")
    p.add_argument("--cseq", type=int, default=None)
    p.set_defaults(func=cmd_bye)

    p = sub.add_parser("cancel", help="CANCEL pending INVITE")
    add_target_args(p)
    add_send_args(p, auth=False)
    add_pai_args(p)
    p.add_argument("--dialog", type=int, required=True)
    p.add_argument("--as", dest="role", choices=("caller", "callee"), default="caller")
    p.set_defaults(func=cmd_cancel)

    p = sub.add_parser("message", help="MESSAGE")
    add_target_args(p)
    add_send_args(p)
    add_pai_args(p)
    p.add_argument("--dialog", type=int, default=None)
    p.add_argument("--to", dest="to_user", default=None)
    p.add_argument("--from-user", default=None)
    p.add_argument("--text", default=None)
    p.add_argument("--file", default=None, help="read text from a file")
    p.add_argument("--as", dest="role", choices=("caller", "callee"), default="caller")
    p.set_defaults(func=cmd_message)

    p = sub.add_parser("refer", help="REFER")
    add_target_args(p)
    add_send_args(p)
    p.add_argument("--dialog", type=int, required=True)
    p.add_argument("--to", dest="refer_to", required=True)
    p.add_argument("--as", dest="role", choices=("caller", "callee"), default="caller")
    p.set_defaults(func=cmd_refer)

    p = sub.add_parser("request", help="send a generic SIP method")
    add_target_args(p)
    add_send_args(p)
    add_pai_args(p)
    p.add_argument("method", help="INVITE/ACK/BYE/CANCEL/INFO/UPDATE/PRACK/...")
    p.add_argument("--dialog", type=int, default=None)
    p.add_argument("--as", dest="role", choices=("caller", "callee"), default="caller")
    p.add_argument("--to", dest="to_user", default=None)
    p.add_argument("--from-user", default=None)
    p.add_argument("--ruri", default=None)
    p.add_argument("--body", default="")
    p.add_argument("--content-type", default=None)
    p.add_argument("--cseq", type=int, default=None)
    p.set_defaults(func=cmd_request)

    p = sub.add_parser("auth-check", help="test Digest authentication")
    add_target_args(p)
    add_send_args(p, allow_no_auth=False)
    p.add_argument("--user", default=None, help="SIP account to test")
    p.add_argument("--method", choices=("OPTIONS", "REGISTER"), default="OPTIONS",
                   help="authentication method (REGISTER can change contact bindings)")
    p.add_argument("--expires", type=int, default=None,
                   help="REGISTER only: contact lifetime in seconds "
                        "(default 120; 0 requests removal)")
    p.add_argument("--show-secret", action="store_true",
                   help="show the password used in the test")
    p.set_defaults(func=cmd_auth_check)

    p = sub.add_parser("demo", help="load a sample pcap")
    p.add_argument("--file", default=None)
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("save-pcap", help="save SIP messages")
    p.add_argument("--out", required=True)
    p.add_argument("--sent", action="store_true", help="save the most recently sent traffic")
    p.set_defaults(func=cmd_save_pcap)

    p = sub.add_parser("config", help="configuration")
    p.add_argument("action", choices=("show", "init", "path"), default="show", nargs="?")
    p.add_argument("--path", default=None)
    p.add_argument("--overwrite", action="store_true")
    p.set_defaults(func=cmd_config)

    p = sub.add_parser("help", help="show help")
    p.set_defaults(func=cmd_help)

    p = sub.add_parser("exit", help="exit the shell")
    p.set_defaults(func=cmd_exit)

    p = sub.add_parser("quit", help="exit the shell")
    p.set_defaults(func=cmd_exit)

    return parser


# ---------------------------------------------------------------------------
# Commands: capture / analysis
# ---------------------------------------------------------------------------

def cmd_interfaces(ctx: Context, args) -> None:
    rows = []
    for iface in local_interfaces():
        rows.append([
            iface["name"], ",".join(iface["ips"]) or "-",
            iface["mac"] or "-", iface["description"] or "-",
        ])
    ui.print_table(["interface", "IP", "MAC", "description"], rows,
                   max_widths=[28, 28, 20, 40])
    print(C.grey("  Tip: use 'sniff --remote' for remote capture."))


def cmd_sniff(ctx: Context, args) -> None:
    state = CaptureState(source="live")
    bpf = args.bpf or ctx.config.capture.get("bpf") or "udp"
    if args.signaling_only:
        bpf = "udp and (port 5060 or port 5061)"
    rtp_enabled = not args.no_rtp
    counts: dict[tuple, int] = {}
    start = time.time()

    def on_sip(msg, _state):
        if args.quiet:
            return
        direction = f"{msg.src}:{msg.src_port} -> {msg.dst}:{msg.dst_port}"
        line = f"{_timestamp(msg.timestamp)}  {direction:38}  {msg.summary()}"
        if msg.is_response:
            code = msg.status_code or 0
            color = C.green if code < 300 else (C.yellow if code < 400 else C.red)
            print(color(line) + C.grey(f"  call={short(msg.call_id, 18)}"))
        else:
            print(C.cyan(line) + C.grey(f"  call={short(msg.call_id, 18)} cseq={msg.cseq}"))

    def on_rtp(pkt, _state):
        if not rtp_enabled:
            return
        key = (pkt.src, pkt.src_port, pkt.dst, pkt.dst_port, pkt.ssrc)
        counts[key] = counts.get(key, 0) + 1
        n = counts[key]
        if not args.quiet and (n == 1 or n % 100 == 0):
            print(C.magenta(f"{_timestamp(pkt.arrived_at)}  RTP {pkt.src}:{pkt.src_port} -> "
                            f"{pkt.dst}:{pkt.dst_port}  PT={pkt.payload_type}  "
                            f"seq={pkt.sequence}  ssrc=0x{pkt.ssrc:08x}  n={n}"))

    save_path = args.save
    if save_path:
        Path(save_path).parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.remote or args.ssh:
            target = args.ssh or ctx.config.remote_ssh
            if not target:
                _print_error("For remote capture, specify --ssh user@host or "
                             "configure remote.ssh in sipx.json.")
                return
            iface = args.remote_iface or ctx.config.remote_iface
            _print_ok(f"remote capture: {target}  iface={iface}  bpf={bpf!r}")
            state = sniff_remote(
                state, target=target,
                key=args.key or ctx.config.remote_key,
                password=args.ssh_password,
                plink=args.plink or ctx.config.plink,
                iface=iface, bpf=bpf, count=args.count, timeout=args.timeout,
                save_path=save_path, on_sip=on_sip, on_rtp=on_rtp,
                rtp_enabled=rtp_enabled, append=args.append,
                sudo=not args.no_sudo and ctx.config.remote_sudo,
            )
        else:
            iface = args.iface
            _print_ok(f"local capture: iface={iface or 'default'}  bpf={bpf!r}")
            state = sniff_local(
                state, iface=iface, bpf=bpf, count=args.count,
                timeout=args.timeout, save_path=save_path,
                on_sip=on_sip, on_rtp=on_rtp, rtp_enabled=rtp_enabled,
                append=args.append, on_packet=_progress(args.count),
            )
    except KeyboardInterrupt:
        print(C.grey("\n  capture stopped (Ctrl+C)"))
    except Exception as exc:
        _print_error(exc)
        return
    state.finalize()
    ctx.state = state
    ctx.capture_iface = None if args.remote or args.ssh else args.iface
    print()
    _print_capture_summary(state)
    if save_path:
        _print_ok(f"pcap: {save_path}")


def _progress(total: int):
    def callback(_pkt):
        pass
    return callback


def _print_capture_summary(state: CaptureState) -> None:
    stats = state.stats()
    print(C.bold("Capture: ") +
          f"{stats['packets']} packets, SIP {stats['sip']}, RTP {stats['rtp']}, "
          f"exchanges {stats['dialogs']}, streams {stats['streams']}, "
          f"{stats['duration']}s")
    if state.ordered_dialogs():
        print(ui.table(
            ["#", "Call-ID", "state", "parties", "time", "duration", "msgs", "RTP"],
            [d.summary_row() for d in state.ordered_dialogs()],
            max_widths=[3, 25, 14, 42, 8, 8, 5, 4],
        ))


def _remote_reachable(ctx: Context, args) -> bool:
    """Quick TCP probe of the SSH port before spawning tcpdump."""
    target = args.ssh or ctx.config.remote_ssh
    _, _, host = target.rpartition("@")
    host = host or target
    hostname, _, port_text = host.partition(":")
    try:
        port = int(port_text) if port_text.isdigit() else 22
    except ValueError:
        port = 22
    import socket
    try:
        with socket.create_connection((hostname, port), timeout=4):
            return True
    except OSError:
        return False


def _monitor_capture(ctx: Context, args, state: CaptureState,
                     stop_event: threading.Event,
                     errors: list[BaseException]) -> None:
    bpf = args.bpf or ctx.config.capture.get("bpf") or "udp"
    if args.signaling_only:
        bpf = "udp and (port 5060 or port 5061)"
    timeout = args.timeout or None
    try:
        if args.local:
            sniff_local(state, iface=args.iface, bpf=bpf, count=args.count,
                        timeout=timeout, save_path=args.save,
                        rtp_enabled=not args.no_rtp,
                        stop_event=stop_event)
        else:
            target = args.ssh or ctx.config.remote_ssh
            if not target:
                _print_warn("remote.ssh is not configured; switching to "
                            "local capture.")
                sniff_local(state, iface=args.iface,
                            bpf=args.bpf or "udp and port 5060",
                            count=args.count, timeout=timeout,
                            save_path=args.save,
                            rtp_enabled=not args.no_rtp,
                            stop_event=stop_event)
                return
            sniff_remote(
                state, target=target,
                key=args.key or ctx.config.remote_key,
                password=args.ssh_password,
                plink=args.plink or ctx.config.plink,
                iface=args.remote_iface or ctx.config.remote_iface,
                bpf=bpf, count=args.count, timeout=timeout,
                save_path=args.save, rtp_enabled=not args.no_rtp,
                verbose=False, stop_event=stop_event,
                sudo=not args.no_sudo and ctx.config.remote_sudo,
            )
    except BaseException as exc:  # noqa: BLE001
        errors.append(exc)


def _monitor_desc(ctx: Context, args) -> str:
    if args.local:
        return f"local iface={args.iface or 'default'}"
    return (f"remote {args.ssh or ctx.config.remote_ssh} "
            f"iface={args.remote_iface or ctx.config.remote_iface}")


def cmd_monitor(ctx: Context, args) -> None:
    state = CaptureState(source="live monitor")
    stop_event = threading.Event()
    errors: list[BaseException] = []
    if args.save:
        Path(args.save).parent.mkdir(parents=True, exist_ok=True)

    if not args.local and getattr(args, "fallback_local", False):
        if not _remote_reachable(ctx, args):
            _print_warn("Remote capture is unavailable (SSH/tcpdump). "
                        "Switching to local capture.")
            args.local = True
            args.bpf = args.bpf or "udp and port 5060"

    desc = _monitor_desc(ctx, args)
    print(C.grey(f"Starting live monitor: {desc}. "
                 f"Ctrl+C stops capture and opens call selection."))
    thread = threading.Thread(
        target=_monitor_capture,
        args=(ctx, args, state, stop_event, errors), daemon=True)
    thread.start()
    started = time.time()
    last_signature = None
    try:
        while thread.is_alive():
            rows = session.live_rows(state)
            signature = tuple(tuple(row) for row in rows)
            interactive = sys.stdout.isatty() and not args.no_clear
            if interactive:
                ui.clear_screen()
            elif signature == last_signature:
                time.sleep(0.8)
                continue
            elapsed = int(time.time() - started)
            print(C.bold(C.cyan(
                f"SIPX live monitor  |  {desc}  |  {elapsed}s  |  "
                f"exchanges {len(state.dialogs)}  |  SIP {state.sip_packets}  "
                f"RTP {state.rtp_packets}")))
            if rows:
                ui.print_table(
                    ["#", "kind", "Call-ID", "state", "parties",
                     "msgs", "RTP", "dur"],
                    rows, max_widths=[3, 12, 26, 14, 46, 5, 5, 7])
            else:
                print(C.grey("  Waiting for SIP INVITE/REGISTER traffic..."))
            print(C.grey("  Ctrl+C = stop capture and select an exchange"))
            last_signature = signature
            time.sleep(1.0)
    except KeyboardInterrupt:
        print()
        print(C.grey("  stopping capture ..."))
        stop_event.set()
    finally:
        stop_event.set()
        thread.join(10)
    state.finalize()
    ctx.state = state
    ctx.capture_iface = args.iface if args.local else None
    print()
    _print_capture_summary(state)
    if args.save:
        _print_ok(f"pcap: {args.save}")
    if errors:
        _print_warn(f"capture: {errors[0]}")
    if not state.dialogs:
        _print_warn("No SIP exchanges were captured. Try a longer --timeout "
                    "or a different BPF filter.")
        return
    _interact(ctx)


def cmd_interact(ctx: Context, args) -> None:
    state = ctx.require_state()
    if not state.dialogs:
        _print_warn("The capture contains no SIP exchanges.")
        return
    _interact(ctx)


_CALL_ACTION_LABELS = {
    "detail": "Show detail & timeline",
    "identities": "Identity report (whole capture)",
    "hashcat": "Build Hashcat digest hash (mode 11400)",
    "digest_crack": "Crack a Hashcat $sip$ hash with a wordlist (standalone)",
    "streams": "RTP streams (whole capture)",
    "audio": "Extract selected RTP audio to WAV",
    "savepcap": "Save this exchange as pcap (SIP + RTP)",
    "json": "Export this exchange as JSON",
    "bye": "Send BYE - terminate the call",
    "cancel": "Send CANCEL - abort pending INVITE",
    "message": "Send MESSAGE inside the dialog",
    "refer": "Send REFER - transfer the call",
    "replay_invite": "Replay captured RTP in a new call",
    "replay_rtp": "Send RTP to a selected stream destination (standalone)",
    "template_invite": "New INVITE using the captured identity (template)",
    "another": "Choose another exchange",
}


def _select_dialog(ctx: Context):
    state = ctx.require_state()
    rows = session.call_rows(state)
    ui.print_table(
        ["#", "kind", "Call-ID", "state", "parties", "msgs", "RTP", "dur", "tags"],
        rows, max_widths=[3, 12, 28, 14, 48, 5, 5, 7, 5])
    answer = ui.ask("SIP exchange # (0 = back)", default="0")
    if not answer.strip().isdigit():
        _print_error("Enter a SIP exchange number or 0.")
        return None
    index = int(answer)
    if index == 0:
        return None
    dialog = state.dialog_by_index(index)
    if dialog is None:
        _print_error(f"SIP exchange #{index} does not exist.")
        return None
    return dialog


def _pick_dialog_stream(ctx: Context, dialog, title: str = "RTP stream"):
    streams = session.streams_for_dialog(ctx.require_state(), dialog)
    if not streams:
        _print_warn("This exchange has no RTP stream.")
        return None
    options = [
        (str(index),
         f"{stream.src}:{stream.src_port} -> {stream.dst}:{stream.dst_port} "
         f"{stream.codec or '-'} {stream.count} pkts")
        for index, stream in enumerate(streams, 1)
    ]
    choice = ui.choose(title, options)
    try:
        return streams[int(choice) - 1]
    except (ValueError, IndexError):
        return None


def _ask_answer_wait() -> float:
    value = ui.ask("Wait for answer (seconds)", default="30")
    try:
        seconds = float(value)
    except ValueError as exc:
        raise CliError("Wait for answer must be a positive number of seconds.") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise CliError("Wait for answer must be a positive number of seconds.")
    return seconds


def _call_actions(ctx: Context, dialog) -> None:
    state = ctx.require_state()
    print(ui.section(f"SIP exchange #{dialog.index} | {dialog.call_id}"))
    print(ui.kv("kind / state", f"{dialog.kind} / {dialog.state}"))
    print(ui.kv("parties", f"{dialog.caller.label} -> {dialog.callee.label}"))
    print(ui.kv("tags", f"caller={dialog.caller.tag or '-'}  "
                         f"callee={dialog.callee.tag or '-'}"))
    print(ui.kv("RTP", f"{len(dialog.rtp_streams)} streams, "
                        f"{sum(s.count for s in dialog.rtp_streams)} packets"))
    available = session.available_actions(dialog)
    while True:
        labels = dict(_CALL_ACTION_LABELS)
        if dialog.state in ("terminated", "cancelled", "failed"):
            labels["bye"] = "Send BYE (historical dialog - may return 481)"
        options = [(key, labels.get(key, key)) for key in available]
        options.append(("digest_crack", labels["digest_crack"]))
        try:
            key = ui.choose("What do you want to do with this exchange?", options)
        except (EOFError, KeyboardInterrupt):
            return
        if key == "another":
            return
        try:
            _call_action(ctx, dialog, key)
        except KeyboardInterrupt:
            print(C.grey("\n  action interrupted"))
        except CliError as exc:
            _print_error(exc)
        except Exception as exc:  # noqa: BLE001 - keep the menu alive
            _print_error(f"{type(exc).__name__}: {exc}")


def _call_action(ctx: Context, dialog, key: str) -> None:
    state = ctx.require_state()
    if key == "detail":
        raw = ui.ask_yes_no("Include raw SIP messages?", default=False)
        cmd_show(ctx, SimpleNamespace(dialog=dialog.index, raw=raw, json=False))
        return
    if key == "identities":
        cmd_identities(ctx, SimpleNamespace(json=False))
        return
    if key == "hashcat":
        out = ui.ask("Hash output file (Enter = print only)", default="",
                     allow_empty=True)
        include_all = ui.ask_yes_no(
            "Include authenticated requests without a 2xx response?",
            default=False)
        cmd_hashcat(ctx, SimpleNamespace(
            dialog=dialog.index, unconfirmed=include_all, json=False,
            out=out or None, index=None, all_records=False))
        return
    if key == "digest_crack":
        source = ui.ask("Hashcat $sip$ hash or file").strip('"')
        wordlist = ui.ask("Wordlist file").strip('"')
        cmd_digest_crack(ctx, SimpleNamespace(
            hash=source, wordlist=wordlist, max_candidates=None,
            out=None, json=False, quiet=False))
        return
    if key == "streams":
        cmd_streams(ctx, SimpleNamespace(json=False))
        return
    if key == "audio":
        stream = _pick_dialog_stream(ctx, dialog, "Extract which stream?")
        if stream is None:
            return
        global_index = session.global_stream_index(state, stream)
        if global_index is None:
            _print_error("Could not map the stream to a global index.")
            return
        out = ui.ask("Output WAV", default=str(
            ctx.captures_dir / f"call_{dialog.index}_stream_{global_index}.wav"))
        cmd_audio(ctx, SimpleNamespace(stream=global_index, out=out,
                                       max_seconds=None))
        return
    if key == "savepcap":
        default = str(ctx.captures_dir / f"call_{dialog.index}.pcap")
        path = ui.ask("Output pcap", default=default)
        path_obj = Path(path)
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        sip_count, rtp_count = session.save_dialog_pcap(path_obj, dialog)
        _print_ok(f"{path_obj}  ({sip_count} SIP + {rtp_count} RTP packets)")
        return
    if key == "json":
        path = ui.ask("JSON file (Enter = print to terminal)", default="",
                      allow_empty=True)
        data = session.dialog_json(dialog)
        text = json.dumps(data, ensure_ascii=False, indent=2)
        if path:
            path_obj = Path(path)
            path_obj.parent.mkdir(parents=True, exist_ok=True)
            path_obj.write_text(text + "\n", encoding="utf-8")
            _print_ok(f"JSON: {path_obj}")
        else:
            print(text)
        return
    if key == "bye":
        roles = [("caller", f"caller: {dialog.caller.label}"),
                 ("callee", f"callee: {dialog.callee.label}")]
        role = ui.choose("Send BYE as", roles)
        reason = ui.ask("Reason (Enter = none)", default="", allow_empty=True)
        pai = ui.ask("P-Asserted-Identity (Enter = none, 'auto' = From)",
                     default="", allow_empty=True)
        pai_value = dialog.party_for_role(role).uri if pai.lower() == "auto" else (pai or None)
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        args = _wizard_ns(dialog=dialog.index, role=role,
                          reason=reason or None, dry_run=not real,
                          no_auth=True, pai=pai_value)
        cmd_bye(ctx, args)
        return
    if key == "cancel":
        roles = [("caller", f"caller: {dialog.caller.label}"),
                 ("callee", f"callee: {dialog.callee.label}")]
        role = ui.choose("Send CANCEL as", roles)
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        args = _wizard_ns(dialog=dialog.index, role=role, dry_run=not real,
                          no_auth=True)
        cmd_cancel(ctx, args)
        return
    if key == "message":
        roles = [("caller", f"caller: {dialog.caller.label}"),
                 ("callee", f"callee: {dialog.callee.label}")]
        role = ui.choose("Send MESSAGE as", roles)
        text = ui.ask("Message text", default="SIPX test message")
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        args = _wizard_ns(dialog=dialog.index, role=role, text=text,
                          to_user=dialog.other_party(role).user,
                          dry_run=not real)
        cmd_message(ctx, args)
        return
    if key == "refer":
        roles = [("caller", f"caller: {dialog.caller.label}"),
                 ("callee", f"callee: {dialog.callee.label}")]
        role = ui.choose("Send REFER as", roles)
        target = ui.ask("Refer-To (extension or URI)", default="213")
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        args = _wizard_ns(dialog=dialog.index, role=role, refer_to=target,
                          dry_run=not real)
        cmd_refer(ctx, args)
        return
    if key == "template_invite":
        identity = ui.choose("Use which captured identity?", [
            ("caller", f"caller: {dialog.caller.label}"),
            ("callee", f"callee: {dialog.callee.label}"),
        ])
        sender = dialog.party_for_role(identity)
        ext = ui.ask("Target extension", default="213")
        from_user = ui.ask("From user", default=sender.user or ctx.config.user or None)
        display = ui.ask("Caller name in From (Enter = none)", default="",
                         allow_empty=True)
        pai_choice = ui.choose("P-Asserted-Identity", [
            ("none", "none"), ("auto", "auto (same SIP URI as From)"),
            ("custom", "custom SIP user/number or URI"),
        ])
        pai = None
        pai_display = None
        if pai_choice == "auto":
            pai = "auto"
        elif pai_choice == "custom":
            pai = ui.ask("PAI user/number or URI (not a display name)")
            pai_display = ui.ask("PAI display name (Enter = none)", default="",
                                 allow_empty=True)
        duration = ui.ask("Media duration (seconds)", default="2")
        answer_wait = _ask_answer_wait()
        record = ui.ask("Save received audio as WAV (Enter = none)", default="",
                        allow_empty=True)
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        args = _wizard_ns(ext=ext, from_user=from_user,
                          from_display=display or None, pai=pai,
                          pai_display=pai_display or None,
                          duration=float(duration), timeout=answer_wait,
                          cancel_after=answer_wait,
                          record=record or None, dry_run=not real)
        cmd_invite(ctx, args)
        return
    if key == "replay_invite":
        stream = _pick_dialog_stream(ctx, dialog, "Replay which stream?")
        if stream is None:
            return
        global_index = session.global_stream_index(state, stream)
        if global_index is None:
            _print_error("Could not map the stream.")
            return
        ext = ui.ask("Target extension", default="999")
        from_user = ui.ask("From user", default=dialog.caller.user or ctx.config.user or None)
        duration = ui.ask("Duration (seconds)",
                          default=f"{stream.duration or stream.count * 0.02:.2f}")
        answer_wait = _ask_answer_wait()
        record = ui.ask("Record received audio (Enter = none)", default="",
                        allow_empty=True)
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        args = _wizard_ns(ext=ext, from_user=from_user, duration=float(duration),
                          timeout=answer_wait, cancel_after=answer_wait,
                          rtp_stream=global_index, record=record or None,
                          dry_run=not real)
        cmd_invite(ctx, args)
        return
    if key == "replay_rtp":
        stream = _pick_dialog_stream(ctx, dialog, "Use the destination of which RTP stream?")
        if stream is None:
            return
        global_index = session.global_stream_index(state, stream)
        if global_index is None:
            _print_error("Could not map the stream.")
            return
        delivery = ui.choose("RTP delivery", [
            ("udp", "Regular UDP (new source IP:port)"),
            ("npcap", "Npcap loopback (local receiver; captured source IP:port)"),
            ("npcap_net", "Npcap network interface (remote receiver; experimental)"),
        ])
        reference_mode = "capture"
        if delivery != "udp":
            reference_mode = ui.choose("RTP reference", [
                ("live", "Capture the latest audio RTP from the active call"),
                ("capture", "Use the last packet in the stored capture"),
            ])
        source_choices = [
            ("captured", "Replay audio from this captured stream"),
            ("wav", "Audio from an uncompressed WAV file"),
            ("tone", "Generated tone"),
            ("silence", "G.711 silence"),
        ]
        if delivery == "udp":
            source_choices.insert(3, ("dtmf", "DTMF telephone-event packets"))
        source = ui.choose("RTP source", source_choices,
                           default=3 if delivery != "udp" else 1)
        payload = stream.primary_payload_type
        if source in ("wav", "tone", "silence") and payload not in (0, 8):
            raise CliError(
                f"This stream uses {stream.codec or f'PT {payload}'}. "
                "WAV, tone and silence require G.711 PCMU (PT 0) or PCMA (PT 8)."
            )
        wav = None
        tone = None
        dtmf = None
        telephone_event_pt = 101
        if source == "wav":
            wav = ui.ask("Uncompressed WAV file").strip('"')
        elif source == "tone":
            raw_tone = ui.ask("Tone frequency (Hz)", default="700")
            try:
                tone = float(raw_tone)
            except ValueError as exc:
                raise CliError("Tone frequency must be a positive number.") from exc
            if not math.isfinite(tone) or tone <= 0:
                raise CliError("Tone frequency must be a positive number.")
        elif source == "dtmf":
            dtmf = ui.ask("DTMF digits")
            raw_pt = ui.ask("telephone-event payload type (from SDP)", default="101")
            if not raw_pt.isdigit() or not 0 <= int(raw_pt) <= 127:
                raise CliError("telephone-event payload type must be 0-127.")
            telephone_event_pt = int(raw_pt)
        captured_target = f"{stream.dst}:{stream.dst_port}"
        inject_iface = None
        if delivery == "npcap_net":
            from scapy.all import conf

            interfaces = local_interfaces()
            local_ips = {str(ip) for item in interfaces for ip in item["ips"]}
            if stream.dst in local_ips:
                raise CliError("This RTP destination is on this computer. "
                               "Use Npcap loopback for the local receiver; "
                               "network egress will not reliably return to it.")
            routed = conf.route.route(stream.dst)[0]
            choices = []
            for item in interfaces:
                pcap_name = str(item.get("pcap_name") or item["name"])
                if pcap_name == r"\Device\NPF_Loopback":
                    continue
                ipv4 = [str(ip) for ip in item["ips"]
                        if ":" not in str(ip)
                        and not ipaddress.IPv4Address(str(ip)).is_link_local
                        and not ipaddress.IPv4Address(str(ip)).is_loopback]
                if not ipv4:
                    continue
                suffix = " (route to target)" if pcap_name == routed else ""
                choices.append((str(item["name"]),
                                f"{', '.join(ipv4[:2])}{suffix}"))
            if not choices:
                raise CliError("No Npcap network interface with an IPv4 address was found.")
            routed_name = next((str(item["name"]) for item in interfaces
                                if str(item.get("pcap_name")) == routed), None)
            default_iface = next((index for index, (name, _label)
                                  in enumerate(choices, 1)
                                  if name == routed_name), 1)
            inject_iface = ui.choose("Outgoing Npcap interface", choices,
                                     default=default_iface)
        if delivery != "udp":
            target = captured_target
            print(C.grey(f"  Captured RTP path: {stream.src}:{stream.src_port} "
                         f"-> {captured_target}"))
        else:
            target = ui.ask("Target IP:PORT", default=captured_target)
        target_origin = (f"captured stream #{global_index} destination"
                         if target == captured_target else "user input (interactive target)")
        if source in ("wav", "dtmf"):
            duration = ui.ask("Maximum duration (seconds; Enter = full source)",
                              default="", allow_empty=True)
        else:
            duration = ui.ask("Duration (seconds)",
                              default=(f"{stream.duration or stream.count * 0.02:.2f}"
                                       if source == "captured" else "5"))
        seconds = None
        if duration:
            try:
                seconds = float(duration)
            except ValueError as exc:
                raise CliError("Duration must be a positive number of seconds.") from exc
            if not math.isfinite(seconds) or seconds <= 0:
                raise CliError("Duration must be a positive number of seconds.")
        real = ui.ask_yes_no("Send for real? (No = dry-run report)", default=False)
        rtp_args = SimpleNamespace(
            target=target, target_origin=target_origin,
            selected_stream=stream, host=None, port=0, dialog=None,
            spoof_stream=global_index if delivery != "udp" else None,
            inject_iface=inject_iface,
            live_ref=reference_mode == "live",
            live_iface=(ctx.capture_iface if reference_mode == "live" else None),
            stream=global_index if source == "captured" else None,
            role="caller", wav=wav, tone=tone, dtmf=dtmf,
            silence=source == "silence",
            payload=payload if payload in (0, 8) else 0,
            telephone_event_pt=telephone_event_pt, duration=seconds, loop=False,
            fast=False, ssrc=None, seq=0, timestamp=0, save_pcap=None,
            dry_run=not real,
        )
        cmd_rtp(ctx, rtp_args)
        return
    _print_warn(f"Unknown action: {key}")


def _interact(ctx: Context) -> None:
    try:
        while True:
            dialog = _select_dialog(ctx)
            if dialog is None:
                return
            _call_actions(ctx, dialog)
            if not ui.ask_yes_no("Select another call?", default=False):
                return
    except (EOFError, KeyboardInterrupt):
        print()
        return


def cmd_load(ctx: Context, args) -> None:
    path = Path(args.file)
    if not path.exists():
        _print_error(f"File does not exist: {path}")
        return
    print(C.grey(f"Loading {path} ..."))
    try:
        state = load_pcap(path, CaptureState(source=str(path)),
                          rtp_enabled=not args.no_rtp)
    except Exception as exc:
        _print_error(exc)
        return
    ctx.state = state
    ctx.capture_iface = None
    if args.json:
        print(state.to_json())
        return
    _print_ok(f"loaded: {path}")
    _print_capture_summary(state)


def cmd_dialogs(ctx: Context, args) -> None:
    state = ctx.require_state()
    if args.json:
        print(state.to_json())
        return
    dialogs = state.ordered_dialogs()
    if not dialogs:
        _print_warn("The capture contains no SIP calls or registrations.")
        return
    ui.print_table(
        ["#", "Call-ID", "state", "parties", "time", "duration", "msgs", "RTP"],
        [d.summary_row() for d in dialogs],
        max_widths=[3, 25, 14, 46, 8, 8, 5, 4],
    )
    print(C.grey("  Detail: show <#>   RTP: streams   Audio: audio <#>"))


def cmd_show(ctx: Context, args) -> None:
    dialog = _resolve_dialog(ctx, args.dialog)
    if args.json:
        print(json.dumps(dialog.to_dict(), ensure_ascii=False, indent=2))
        return
    print(ui.section(f"SIP exchange #{dialog.index}  {dialog.call_id}"))
    print(ui.kv("kind", dialog.kind))
    print(ui.kv("state", dialog.state))
    print(ui.kv("time", f"{_timestamp(dialog.start_time)} - {_timestamp(dialog.end_time)}"
                       f"  ({dialog.duration:.1f}s)"))
    print(ui.kv("Caller", f"{dialog.caller.uri}  tag={dialog.caller.tag or '-'}"))
    print(ui.kv("", f"contact={dialog.caller.contact or '-'}  "
                     f"ip={dialog.caller.ip or '-'}:{dialog.caller.port or '-'}  "
                     f"media={dialog.caller.media_ip or '-'}:{dialog.caller.media_port or '-'}"))
    print(ui.kv("Callee", f"{dialog.callee.uri}  tag={dialog.callee.tag or '-'}"))
    print(ui.kv("", f"contact={dialog.callee.contact or '-'}  "
                     f"ip={dialog.callee.ip or '-'}:{dialog.callee.port or '-'}  "
                     f"media={dialog.callee.media_ip or '-'}:{dialog.callee.media_port or '-'}"))
    print(ui.kv("PBX/target", ", ".join(dialog.pbx_hosts) or "-"))
    print(ui.kv("Request-URI", ", ".join(dialog.request_uris) or "-"))
    print(ui.kv("CSeq", f"caller={dialog.cseq.get('caller', 0)}  "
                        f"callee={dialog.cseq.get('callee', 0)}"))
    print(ui.kv("PAI", ", ".join(p.raw for p in dialog.pai) or "-"))
    print(ui.kv("RPID", ", ".join(p.raw for p in dialog.rpid) or "-"))
    print(ui.kv("Auth user", ", ".join(dialog.auth_usernames) or "-"))
    print(ui.kv("Diversion", ", ".join(p.raw for p in dialog.diversions) or "-"))
    print(ui.kv("Methods", ", ".join(dialog.methods) or "-"))
    if dialog.routes:
        print(ui.kv("Route set", " | ".join(dialog.routes)))
    if dialog.rtp_streams:
        print(ui.section("RTP streams"))
        ui.print_table(["#", "src", "sport", "dst", "dport", "SSRC", "codec",
                        "pkts", "loss", "duration", "call"],
                       [ [str(i), s.src, str(s.src_port), s.dst, str(s.dst_port),
                          f"0x{s.ssrc:08x}", s.codec, str(s.count),
                          f"{s.stats().get('lost_pct', 0)}%", f"{s.duration:.1f}s",
                          str(s.dialog_id)]
                         for i, s in enumerate(dialog.rtp_streams, 1)],
                       max_widths=[3, 18, 6, 18, 6, 10, 16, 6, 7, 8, 5])
    print(ui.section("Timeline"))
    messages = dialog.messages if not args.raw else dialog.messages
    for msg in messages[-60:]:
        direction = f"{msg.src}:{msg.src_port} -> {msg.dst}:{msg.dst_port}"
        if msg.is_response:
            code = msg.status_code or 0
            color = C.green if code < 300 else (C.yellow if code < 400 else C.red)
            print(f"  {_timestamp(msg.timestamp)}  {C.grey(direction):46}  "
                  f"{color(msg.summary())}  {C.grey(f'CSeq {msg.cseq}')}")
        else:
            print(f"  {_timestamp(msg.timestamp)}  {C.grey(direction):46}  "
                  f"{C.cyan(msg.summary())}  {C.grey(f'CSeq {msg.cseq}')}")
        if args.raw:
            print(ui.message_preview(msg.text, title=msg.summary(), max_body_lines=100))


def cmd_streams(ctx: Context, args) -> None:
    state = ctx.require_state()
    streams = state.ordered_streams()
    if args.json:
        print(json.dumps([{"index": i, "dialog": s.dialog_id, **s.stats(),
                           "src": s.src, "src_port": s.src_port, "dst": s.dst,
                           "dst_port": s.dst_port, "codec": s.codec}
                          for i, s in enumerate(streams, 1)],
                         ensure_ascii=False, indent=2))
        return
    if not streams:
        _print_warn("No RTP streams.")
        return
    ui.print_table(["#", "src", "sport", "dst", "dport", "SSRC", "codec",
                    "pkts", "loss", "duration", "call"],
                   [[str(i), s.src, str(s.src_port), s.dst, str(s.dst_port),
                     f"0x{s.ssrc:08x}", s.codec, str(s.count),
                     f"{s.stats().get('lost_pct', 0)}%", f"{s.duration:.1f}s",
                     str(s.dialog_id)]
                    for i, s in enumerate(streams, 1)],
                   max_widths=[3, 18, 6, 18, 6, 10, 16, 6, 7, 8, 5])
    print(C.grey("  Decode: audio <#> --out file.wav"))


def cmd_audio(ctx: Context, args) -> None:
    state = ctx.require_state()
    stream = state.stream_by_index(args.stream)
    if stream is None:
        streams = state.ordered_streams()
        _print_error(f"Stream #{args.stream} does not exist (1-{len(streams)}).")
        return
    out = args.out or str(ctx.captures_dir / f"stream_{args.stream}.wav")
    try:
        info = stream.to_wav(out, max_seconds=args.max_seconds)
    except Exception as exc:
        _print_error(exc)
        return
    _print_ok(f"WAV: {info['path']}  {info['seconds']}s  {info['codec']}  "
              f"{info['bytes']} B")


def _capture_live_rtp_reference(stream: RtpStream,
                                iface: str | None) -> tuple[RtpPacket, str]:
    """Refresh one RTP stream without changing the loaded capture state."""
    if not iface:
        from scapy.all import conf
        iface = conf.route.route(stream.src)[0]
    if not iface:
        raise CliError("Could not identify the interface carrying this RTP "
                       "stream. Capture it with 'sniff --iface ...' or use "
                       "--live-iface.")
    bpf = (f"udp and src host {stream.src} and src port {stream.src_port} "
           f"and dst host {stream.dst} and dst port {stream.dst_port}")
    matching: list[RtpPacket] = []

    def on_rtp(packet: RtpPacket, _state: CaptureState) -> None:
        if (packet.src == stream.src and packet.src_port == stream.src_port
                and packet.dst == stream.dst and packet.dst_port == stream.dst_port
                and packet.ssrc == stream.ssrc
                and packet.payload_type == stream.primary_payload_type
                and len(packet.payload) == 160):
            matching.append(packet)

    try:
        sniff_local(CaptureState(source="live RTP reference"), iface=iface,
                    bpf=bpf, count=10, timeout=2.0, on_rtp=on_rtp,
                    rtp_enabled=True)
    except Exception as exc:
        raise CliError(f"Live RTP capture failed on {iface}: {exc}") from exc
    if not matching:
        raise CliError("No current audio RTP packets matched this stream. "
                       "Check that the call is active and the capture interface "
                       "is correct, or choose the stored capture reference.")
    return max(matching, key=lambda packet: packet.arrived_at), iface


def cmd_rtp(ctx: Context, args) -> None:
    host = args.host
    port = args.port

    if args.target:
        value = args.target.strip()
        if value.startswith("[") and "]" in value:
            close = value.index("]")
            parsed_host = value[1:close]
            rest = value[close + 1:]
            parsed_port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 0
            host = host or parsed_host
            port = port or parsed_port
        elif ":" in value:
            parsed_host, raw_port = value.rsplit(":", 1)
            if raw_port.isdigit():
                host = host or parsed_host
                port = port or int(raw_port)
            else:
                host = host or value
        else:
            host = host or value

    stream = None
    dialog = None
    if args.stream is not None:
        state = ctx.require_state()
        stream = state.stream_by_index(args.stream)
        if stream is None:
            _print_error(f"RTP stream #{args.stream} does not exist.")
            return

    if args.dialog is not None:
        dialog = _resolve_dialog(ctx, args.dialog)
        party = dialog.other_party(args.role)
        host = host or party.media_ip or party.ip
        port = port or party.media_port or party.port

    if stream is not None:
        host = host or stream.dst
        port = port or stream.dst_port

    spoof_source = None
    spoof_reference = None
    spoof_index = getattr(args, "spoof_stream", None)
    inject_iface = getattr(args, "inject_iface", None)
    live_ref = getattr(args, "live_ref", False)
    if live_ref and spoof_index is None:
        raise CliError("--live-ref requires --spoof-stream.")
    if getattr(args, "live_iface", None) and not live_ref:
        raise CliError("--live-iface requires --live-ref.")
    if inject_iface and spoof_index is None:
        raise CliError("--inject-iface requires --spoof-stream.")
    if spoof_index is not None:
        state = ctx.require_state()
        spoof_stream = state.stream_by_index(spoof_index)
        if spoof_stream is None:
            raise CliError(f"RTP stream #{spoof_index} does not exist.")
        if spoof_stream.primary_payload_type not in (0, 8):
            raise CliError("Npcap spoofing requires a captured G.711 PCMU "
                           "or PCMA audio stream.")
        try:
            ipaddress.IPv4Address(spoof_stream.src)
            ipaddress.IPv4Address(spoof_stream.dst)
        except ValueError as exc:
            raise CliError("Npcap spoofing supports IPv4 RTP streams only.") from exc
        interfaces = local_interfaces()
        local_ips = {str(ip) for iface in interfaces for ip in iface["ips"]}
        if inject_iface is None:
            if spoof_stream.dst not in local_ips:
                raise CliError("Npcap loopback injection requires a captured RTP "
                               "destination IP on this computer. Use "
                               "--inject-iface for a remote receiver.")
        else:
            if spoof_stream.dst in local_ips:
                raise CliError("The captured RTP destination is on this computer; "
                               "use Npcap loopback rather than network egress.")
            chosen = next((item for item in interfaces
                           if inject_iface.casefold() in (
                               str(item.get("name", "")).casefold(),
                               str(item.get("pcap_name", "")).casefold())), None)
            if chosen is None:
                raise CliError(f"Npcap interface {inject_iface!r} was not found. "
                               "Run 'interfaces' to list available adapters.")
            inject_iface = str(chosen.get("pcap_name") or chosen["name"])
            from scapy.all import conf
            routed = conf.route.route(spoof_stream.dst)[0]
            if routed != inject_iface:
                raise CliError(
                    f"The route to {spoof_stream.dst} uses {routed}, not "
                    f"{chosen['name']}. Select the routed interface.")
            args.inject_iface = inject_iface
            args.inject_iface_label = str(chosen["name"])
        audio_packets = [packet for packet in spoof_stream.packets
                         if packet.payload_type == spoof_stream.primary_payload_type]
        if not audio_packets:
            raise CliError("The selected RTP stream has no audio packets to continue.")
        spoof_reference = max(audio_packets,
                              key=lambda packet: packet.arrived_at)
        if len(spoof_reference.payload) != 160:
            raise CliError("Npcap spoofing requires 20 ms G.711 audio packets "
                           "(160-byte payload).")
        if live_ref:
            requested_iface = getattr(args, "live_iface", None) or ctx.capture_iface
            _print_hint("Refreshing the selected RTP stream from live traffic ...")
            spoof_reference, refreshed_iface = _capture_live_rtp_reference(
                spoof_stream, requested_iface)
            args.live_iface = refreshed_iface
            args.spoof_reference_origin = "live RTP"
        else:
            args.spoof_reference_origin = "stored capture"
        age = time.time() - spoof_reference.arrived_at
        if age < -1:
            raise CliError("The RTP capture timestamp is ahead of this "
                           "computer's clock; sequence/timestamp cannot be "
                           "estimated reliably. Check clock synchronization.")
        args.spoof_reference_age = age
        args.spoof_reference_seq = spoof_reference.sequence
        args.spoof_reference_timestamp = spoof_reference.timestamp
        if (host and host != spoof_stream.dst) or (
                port and port != spoof_stream.dst_port):
            raise CliError("--spoof-stream uses the captured RTP destination; "
                           "do not override it with --target/--host/--port.")
        if args.payload is None:
            args.payload = spoof_stream.primary_payload_type
        elif args.payload != spoof_stream.primary_payload_type:
            raise CliError("The RTP payload type must match the captured audio "
                           f"stream (PT {spoof_stream.primary_payload_type}).")
        if args.fast:
            raise CliError("Npcap stream injection requires 20 ms RTP pacing; "
                           "omit --fast.")
        if args.dtmf:
            raise CliError("Npcap stream injection supports G.711 audio only, "
                           "not DTMF telephone events.")
        if args.ssrc is not None or args.seq or args.timestamp:
            raise CliError("Npcap stream injection reuses the captured SSRC "
                           "and estimates sequence/timestamp automatically.")
        spoof_source = (spoof_stream.src, spoof_stream.src_port)
        host, port = spoof_stream.dst, spoof_stream.dst_port
        args.selected_stream = spoof_stream
        if not getattr(args, "target_origin", None):
            args.target_origin = f"captured stream #{spoof_index} destination"

    if args.payload is None:
        args.payload = 0

    if not host or not port:
        raise CliError(
            "Specify --target IP:PORT, --dialog/--stream with a media "
            "port, or both --host and --port."
        )

    ssrc = None
    if args.ssrc:
        try:
            ssrc = int(args.ssrc, 0)
        except ValueError as exc:
            raise CliError(f"Invalid SSRC: {args.ssrc!r}") from exc

    has_source = bool(args.wav or args.tone is not None or args.dtmf
                      or args.silence or stream is not None)
    if not has_source:
        if args.duration:
            args.silence = True
        else:
            raise CliError(
                "Specify a source: --wav FILE, --tone HZ, --dtmf DIGITS, "
                "--stream # or --silence."
            )

    try:
        result = actions.inject_rtp(
            host=host, port=port, wav_path=args.wav, tone=args.tone,
            dtmf=args.dtmf, silence=args.silence, stream=stream,
            payload_type=args.payload, telephone_event=args.telephone_event_pt,
            duration=args.duration, loop=args.loop, ssrc=ssrc,
            sequence=args.seq, timestamp=args.timestamp,
            realtime=not args.fast, dry_run=args.dry_run,
            spoof_source=spoof_source, spoof_reference=spoof_reference,
            inject_iface=inject_iface,
        )
    except Exception as exc:  # noqa: BLE001 - keep CLI friendly
        _print_error(exc)
        return

    if ctx.explain:
        print(explain.render_report(_report_rtp(ctx, args, result,
                                               dialog=dialog, stream=stream)))
    else:
        print(ui.section("RTP injection"))
        print(ui.kv("target", result.target))
        print(ui.kv("source", result.source))
        print(ui.kv("packets", result.packets))
        print(ui.kv("payload", f"{result.payload_bytes} B"))
        print(ui.kv("duration", f"{result.duration}s"))
        print(ui.kv("SSRC", f"0x{result.ssrc:08x}"))
    ctx.last = result  # type: ignore[assignment]
    if result.dry_run:
        print(C.green("  dry-run: nothing was sent"))
    elif result.note:
        print(C.grey("  " + result.note))
    if args.loop and args.duration is None and not result.dry_run:
        print(C.grey("  loop without --duration runs until Ctrl+C"))

    if args.save_pcap:
        if not result.sent:
            _print_warn("No RTP packets were sent; the pcap was not saved.")
        else:
            target = Path(args.save_pcap)
            target.parent.mkdir(parents=True, exist_ok=True)
            write_sip_pcap(target, result.sent)
            _print_ok(f"RTP pcap: {target}")


def cmd_identities(ctx: Context, args) -> None:
    state = ctx.require_state()
    rows = state.identities()
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    if not rows:
        _print_warn("No identities found.")
        return
    print(C.grey("  From = identity in the SIP header; PAI = P-Asserted-Identity; "
                 "Auth = Digest username; Contact = advertised endpoint."))
    ui.print_table(["#", "From", "PAI", "Auth", "Contact", "sources", "status"],
                   [[str(r["dialog"]), short(str(r["from"]), 35), short(str(r["pai"]), 40),
                     str(r["auth"]), str(r["contact"]),
                     ",".join(x for x in (
                         "PAI" if r["pai_users"] else "",
                         "AUTH" if r["auth"] != "-" else "",
                         "CONTACT" if r["contact"] != "-" else "") if x) or "-",
                     "!" if r["mismatch"] else "ok"]
                    for r in rows],
                   max_widths=[3, 36, 42, 18, 18, 12, 5])
    if any(r["mismatch"] for r in rows):
        _print_warn("Identity mismatch found; see the 'status' column.")


def cmd_hashcat(ctx: Context, args) -> None:
    state = ctx.require_state()
    dialog = None
    if getattr(args, "dialog", None) is not None:
        dialog = state.dialog_by_index(args.dialog)
        if dialog is None:
            _print_error(f"SIP exchange #{args.dialog} does not exist.")
            return
    records = collect_digest_records(
        state, dialog=dialog,
        include_unconfirmed=getattr(args, "unconfirmed", False),
    )
    if not records:
        if dialog is None:
            _print_warn("No authenticated SIP request with a 2xx response was "
                        "found in this capture.")
        else:
            _print_warn(f"SIP exchange #{dialog.index} has no authenticated "
                        "request with a 2xx response.")
        _print_hint("Use --unconfirmed to include Authorization headers that "
                    "were not confirmed by a 2xx response.")
        return

    if getattr(args, "index", None) is not None:
        index = args.index
        if index < 1 or index > len(records):
            _print_error(f"--index must be from 1 to {len(records)}.")
            return
        records = [records[index - 1]]

    record_numbers = {id(record): number
                      for number, record in enumerate(records, 1)}
    supported = [record for record in records if record.supported]
    unsupported = [record for record in records if not record.supported]

    # Hashcat mode 11400 derives the salt from username:realm and keeps one
    # nonce per salt.  Emitting several captured nonces for the same account
    # would silently leave all but one record uncrackable.
    not_emitted: list[DigestRecord] = []
    if getattr(args, "index", None) is None and not getattr(args, "all_records", False):
        best: dict[tuple[str, str], DigestRecord] = {}
        for record in supported:
            salt = (record.username, record.realm)
            current = best.get(salt)
            if current is None:
                best[salt] = record
            elif record.confirmed and not current.confirmed:
                # With --unconfirmed, prefer a later successful transaction
                # over an earlier rejected attempt for the same account.
                best[salt] = record
                not_emitted.append(current)
            else:
                not_emitted.append(record)
        supported = [record for record in supported
                     if best[(record.username, record.realm)] is record]

    if getattr(args, "json", False):
        data = {
            "source": state.source,
            "mode": HASHCAT_MODE,
            "records": [record.to_dict() for record in records],
            "hashes": [hashcat_line(record) for record in supported],
            "not_emitted": [
                {
                    "record": record_numbers[id(record)],
                    "method": record.method,
                    "username": record.username,
                    "realm": record.realm,
                    "reason": "Hashcat mode 11400 uses one nonce per "
                              "username/realm salt",
                }
                for record in not_emitted
            ],
        }
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return

    print(ui.section("Captured Digest authentication -> Hashcat mode 11400"))
    rows = []
    for index, record in enumerate(records, 1):
        rows.append([
            str(index),
            str(record.dialog_index) if record.dialog_index else "-",
            record.method,
            short(record.username, 20),
            short(record.realm, 28),
            record.qop or "-",
            record.status_text,
            record.algorithm if record.supported else "unsupported",
        ])
    ui.print_table(
        ["#", "dialog", "method", "user", "realm", "qop", "final response",
         "algorithm"],
        rows, max_widths=[3, 6, 10, 20, 30, 6, 16, 12])

    if unsupported:
        print(C.grey("  Skipped records:"))
        for record in unsupported:
            print(C.grey(f"    - {record.method} user={record.username or '-'}: "
                         f"{record.reason}"))
    if not supported:
        _print_warn("No record is compatible with Hashcat mode 11400.")
        return

    if not_emitted:
        print(C.grey("  Not emitted: the same username/realm salt as an earlier "
                     "record."))
        for record in not_emitted:
            number = record_numbers[id(record)]
            print(C.grey(f"    - #{number} {record.method} user={record.username}: "
                         f"Hashcat can crack one nonce per salt. "
                         f"Use --index {number} to select this record."))

    lines = [hashcat_line(record) for record in supported]
    print(ui.section("Hashcat mode 11400 records"))
    for line in lines:
        print(line)

    if getattr(args, "out", None):
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        _print_ok(f"{len(lines)} hash(es) -> {path}")
    else:
        _print_hint("Add --out <file> to save the records for Hashcat.")
    _print_hint("Run: hashcat -m 11400 -a 0 <file> <wordlist> "
                "--potfile-disable")
    _print_hint("The records are challenge/response values, not plaintext "
                "passwords.")


def cmd_digest_crack(ctx: Context, args) -> None:
    try:
        loaded = load_hashes(args.hash)
        max_candidates = getattr(args, "max_candidates", None)
        if max_candidates is not None and max_candidates < 1:
            raise ValueError("--max-candidates must be a positive number.")
        wordlist = Path(args.wordlist).expanduser()
        if not wordlist.is_file():
            raise ValueError(f"Wordlist not found: {wordlist}")
    except ValueError as exc:
        raise CliError(str(exc)) from exc

    as_json = getattr(args, "json", False)
    show_progress = (not getattr(args, "quiet", False) and not as_json
                     and sys.stderr.isatty())

    if not as_json:
        print(ui.section("Digest dictionary crack - Hashcat mode 11400"))
        print(ui.kv("Hash source", loaded.source))
        print(ui.kv("Hashes", f"{len(loaded.hashes)} record(s)"))
        print(ui.kv("Wordlist", str(wordlist)))
        for reason in loaded.skipped:
            _print_warn(f"Skipped {reason}")

    def progress(done: int, elapsed: float) -> None:
        rate = done / elapsed if elapsed > 0 else 0.0
        sys.stderr.write(f"\r  tried {done:,} candidates ({rate:,.0f}/s)")
        sys.stderr.flush()

    report = crack_hashes(
        loaded.hashes, wordlist,
        max_candidates=max_candidates,
        progress=progress if show_progress else None,
    )
    if show_progress:
        sys.stderr.write("\r" + " " * 60 + "\r")
        sys.stderr.flush()

    out_path: Path | None = None
    out_count = 0
    if getattr(args, "out", None):
        found = [result for result in report.results if result.found]
        if found:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            lines = [f"{result.hash.username}:{result.password}"
                     for result in found]
            out_path.write_text("\n".join(lines) + "\n", encoding="utf-8",
                                newline="\n")
            out_count = len(lines)

    if as_json:
        records = []
        for number, result in enumerate(report.results, 1):
            records.append({
                "index": number,
                **result.hash.to_dict(),
                "found": result.found,
                "password": result.password,
                "attempts": result.attempts,
            })
        data = {
            "source": loaded.source,
            "mode": HASHCAT_MODE,
            "wordlist": report.wordlist,
            "candidates": report.candidates,
            "elapsed_seconds": round(report.elapsed, 3),
            "cracked": report.cracked,
            "records": records,
            "skipped": loaded.skipped,
        }
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return

    rows = []
    for number, result in enumerate(report.results, 1):
        digest = result.hash
        rows.append([
            str(number),
            short(digest.username, 20),
            short(digest.realm, 28),
            digest.method,
            digest.qop or "-",
            short(result.password, 40) if result.found else "-",
        ])
    ui.print_table(["#", "user", "realm", "method", "qop", "password"],
                   rows, max_widths=[3, 20, 28, 10, 6, 42])
    print()
    print(ui.kv("Tried", f"{report.candidates:,} candidate(s) in "
                          f"{report.elapsed:.2f}s ({report.rate:,.0f}/s)"))
    if report.cracked:
        _print_ok(f"{report.cracked}/{len(report.results)} hash(es) cracked")
        missing = len(report.results) - report.cracked
        if missing:
            _print_warn(f"{missing} hash(es) not cracked.")
    else:
        _print_warn("No hash was cracked with this wordlist.")
        _print_hint("Try a larger dictionary or Hashcat with rules/masks.")
    if out_path is not None:
        _print_ok(f"{out_count} credential(s) -> {out_path}")
    elif getattr(args, "out", None):
        _print_warn("Nothing to write: no password was found.")
    else:
        _print_hint("Add --out <file> to save the found user:password lines.")
    _print_hint("Use recovered passwords only on accounts you are authorized "
                "to test.")


def _save_sent_pcap(path: str | None,
                    results: Iterable[actions.SendResult | None]) -> None:
    if not path:
        return
    sent: list[tuple[float, str, str, int, int, bytes]] = []
    for result in results:
        if result is not None:
            sent.extend(result.sent)
    if not sent:
        print(C.yellow("WARNING: ") + "No packets were sent; the pcap was not "
              "saved.", file=sys.stderr)
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    write_sip_pcap(target, sent)
    print(C.green("OK: ") + f"Sent traffic saved: {target}", file=sys.stderr)


def cmd_methods(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    user = _need_user(ctx, args)
    target = args.target or user
    requested = enumeration.parse_methods(args.methods)

    planned = requested or list(enumeration.DEFAULT_METHODS)
    if args.safe:
        planned = [method for method in planned
                   if method in enumeration.SAFE_METHODS]
    side_effects = [method for method in planned
                    if method in enumeration.SIDE_EFFECT_METHODS]

    if args.dry_run:
        print(ui.section("SIP method enumeration (dry-run)"))
        print(ui.kv("target", f"{host}:{port}  domain={domain}"))
        print(ui.kv("From / auth user", user))
        print(ui.kv("Request target", target))
        print(ui.kv("methods", ", ".join(planned) or "-"))
        if side_effects:
            _print_warn("These methods can have side effects: "
                        + ", ".join(side_effects))
        _print_hint("No SIP packets were sent.")
        return

    if side_effects and not args.yes:
        raise CliError(
            "Method probing would send methods with possible side effects: "
            + ", ".join(side_effects)
            + ". Re-run with --yes to confirm, or use --safe for a read-only "
              "probe.")

    creds = None
    if not getattr(args, "no_auth", False):
        creds = _resolve_credentials(ctx, args, user)
    if not args.json:
        if creds is not None:
            _print_hint(f"Authenticated probes will use Digest user "
                        f"{creds.username}.")
        else:
            _print_hint("Authenticated probes are disabled; only "
                        "unauthenticated responses will be compared.")

    def progress(done: int, total: int, method: str) -> None:
        if sys.stdout.isatty() and not args.json:
            print(f"\r  probing {done}/{total}: {method:<10}",
                  end="", flush=True)

    probes, allow = enumeration.probe_methods(
        host=host, port=port, domain=domain, user=user, target=target,
        credentials=creds, methods=requested, safe_only=args.safe,
        timeout=args.timeout,
        extra_headers=_headers(args),
        user_agent=args.user_agent or "SIPX/1.0",
        progress=progress,
    )
    if sys.stdout.isatty() and not args.json:
        print()

    if args.json:
        data = {
            "host": host,
            "port": port,
            "domain": domain,
            "user": user,
            "target": target,
            "allow": allow,
            "no_auth": [probe.method for probe in probes if probe.no_auth],
            "methods": [probe.to_dict() for probe in probes],
        }
        _save_sent_pcap(args.save_pcap,
                        [r for probe in probes for r in (probe.unauth, probe.auth)])
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return

    print(ui.section("SIP method enumeration"))
    print(ui.kv("target", f"{host}:{port}  domain={domain}"))
    print(ui.kv("From / auth user", user))
    print(ui.kv("Request target", target))
    if allow:
        print(ui.kv("OPTIONS Allow", ", ".join(allow)))
    else:
        print(ui.kv("OPTIONS Allow", "not advertised"))

    ui.print_table(
        ["method", "unauth", "auth", "verdict", "advertised"],
        [[probe.method, probe.unauth_status, probe.auth_status,
          probe.verdict, "yes" if probe.advertised else "-"]
         for probe in probes],
        max_widths=[10, 18, 18, 20, 10],
    )

    no_auth = [probe.method for probe in probes if probe.no_auth]
    if no_auth:
        _print_warn("Methods accepted without authentication: "
                    + ", ".join(no_auth))
    else:
        _print_ok("No probed method was accepted without authentication.")
    _print_hint("`auth` shows the final response after a Digest retry; '-' means "
                "no authenticated probe was needed or configured.")
    _print_hint("ACK, CANCEL, and PRACK can time out outside a dialog; a "
                "timeout does not prove that a method is unavailable.")
    _save_sent_pcap(args.save_pcap,
                    [r for probe in probes for r in (probe.unauth, probe.auth)])


def cmd_extensions(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    user = args.user or ctx.config.user or "sipx"
    method = args.method.upper()
    try:
        extensions = enumeration.parse_extensions(
            args.extensions, args.start, args.end, max_count=args.max)
    except ValueError as exc:
        raise CliError(str(exc)) from exc

    if args.dry_run:
        print(ui.section("Extension enumeration (dry-run)"))
        print(ui.kv("target", f"{host}:{port}  domain={domain}"))
        print(ui.kv("From user", user))
        print(ui.kv("method", method + (" (rings briefly)"
                                        if method == "INVITE" else " (quiet)")))
        print(ui.kv("extensions", f"{len(extensions)} selected"))
        print(ui.kv("sample", ", ".join(extensions[:10])
                    + (" ..." if len(extensions) > 10 else "")))
        _print_hint(f"{method} probes are not sent in dry-run mode.")
        return

    creds = None
    if not getattr(args, "no_auth", False):
        if args.auth or args.password or args.password_stdin:
            # Explicit auth source: allow a password prompt when needed.
            creds = _resolve_credentials(ctx, args, user)
        elif ctx.config.password_for(user):
            # --user alone uses a password from SIPX_PASSWORD or sipx.json,
            # but never prompts for one during a scan.
            creds = _resolve_credentials(ctx, args, user, prompt=False)
    if not args.json:
        if creds is not None:
            _print_hint(f"Authenticated {method} will use Digest user "
                        f"{creds.username}.")
        else:
            _print_hint(f"Using unauthenticated {method} probes. Use --auth "
                        "USER[:PASSWORD] to authenticate.")
        if method == "INVITE":
            _print_hint("INVITE rings each extension briefly; use --method "
                        "OPTIONS for a quiet scan.")

    def progress(done: int, total: int, probe) -> None:
        if sys.stdout.isatty() and not args.json:
            print(f"\r  {method} {done}/{total}: {probe.extension:<8} "
                  f"{probe.status:<16}", end="", flush=True)

    results = enumeration.enumerate_extensions(
        host=host, port=port, domain=domain, user=user,
        extensions=extensions, credentials=creds, timeout=args.timeout,
        concurrency=args.concurrency, method=method,
        ring_wait=args.ring_wait, extra_headers=_headers(args),
        user_agent=args.user_agent or "SIPX/1.0", progress=progress,
    )
    if sys.stdout.isatty() and not args.json:
        print()

    _save_sent_pcap(args.save_pcap, [probe.result for probe in results])

    counts: dict[str, int] = {}
    for probe in results:
        counts[probe.note] = counts.get(probe.note, 0) + 1

    if args.json:
        print(json.dumps({
            "host": host,
            "port": port,
            "domain": domain,
            "user": user,
            "method": method,
            "counts": counts,
            "extensions": [probe.to_dict() for probe in results],
        }, ensure_ascii=False, indent=2))
        return

    visible = results if args.all else [probe for probe in results if probe.found]
    print(ui.section(f"Extension enumeration ({method})"))
    print(ui.kv("target", f"{host}:{port}  domain={domain}"))
    print(ui.kv("From user", user))
    print(ui.kv("method", method + (" (rings briefly)"
                                    if method == "INVITE" else " (quiet)")))
    print(ui.kv("probes", f"{len(results)}  concurrency={args.concurrency}"))
    if visible:
        ui.print_table(
            ["extension", "response", "verdict", "Allow"],
            [[probe.extension, probe.status, probe.note,
              ", ".join(probe.allow) or "-"] for probe in visible],
            max_widths=[10, 18, 18, 24],
        )
    else:
        _print_warn("No interesting responses found. Use --all to show "
                    "404/timeout rows.")
    print(ui.kv("summary", "  ".join(f"{key}={value}"
                                    for key, value in sorted(counts.items()))))
    if method == "INVITE":
        _print_hint("INVITE rings each extension; SIPX sends CANCEL after "
                    f"{args.ring_wait:g}s. A 401/407 may be the PBX "
                    "challenging every INVITE; use --auth to see which "
                    "extensions exist. Use --method OPTIONS for a quiet scan.")
    else:
        _print_hint("OPTIONS does not ring an extension or change a "
                    "registration. A 401/407 usually means the extension "
                    "exists but requires auth.")


def cmd_stats(ctx: Context, args) -> None:
    state = ctx.require_state()
    stats = state.stats()
    if args.json:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
        return
    for key, value in stats.items():
        print(ui.kv(str(key), value))


def cmd_save_pcap(ctx: Context, args) -> None:
    path = Path(args.out)
    if args.sent:
        if ctx.last is None or not ctx.last.sent:
            _print_error("No sent traffic is available.")
            return
        messages = ctx.last.sent
    else:
        state = ctx.require_state()
        messages = [(m.timestamp, m.src, m.dst, m.src_port, m.dst_port, m.raw)
                    for m in state.messages]
        if not messages:
            _print_error("The capture contains no SIP messages.")
            return
    path.parent.mkdir(parents=True, exist_ok=True)
    write_sip_pcap(path, messages)
    _print_ok(f"pcap: {path}")


# ---------------------------------------------------------------------------
# Commands: sending
# ---------------------------------------------------------------------------

def cmd_options(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    user = _need_user(ctx, args)
    if getattr(args, "dry_run", False) and not ctx.config.password_for(user):
        creds = None
    else:
        creds = _resolve_credentials(ctx, args, user)
    result = actions.send_options(
        host=host, port=port, user=user, domain=domain, credentials=creds,
        pai=_resolve_pai(args, f"sip:{user}@{domain}"),
        pai_display=args.pai_display,
        user_agent_value=args.user_agent or "SIPX/1.0",
        timeout=args.timeout, extra_headers=_headers(args),
        dry_run=args.dry_run,
    )
    if ctx.explain:
        ctx.last_report = _report_options(ctx, args, result)
    _finish(ctx, args, result)


def _headers(args) -> list[tuple[str, str]]:
    headers = []
    for item in getattr(args, "header", []) or []:
        if ":" in item:
            name, value = item.split(":", 1)
            headers.append((name.strip(), value.strip()))
    if getattr(args, "privacy", None):
        headers.append(("Privacy", args.privacy))
    return headers


def cmd_register(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    user = _need_user(ctx, args)
    creds = _resolve_credentials(ctx, args, user)
    expires = 0 if args.deregister else args.expires
    result = actions.send_register(
        host=host, port=port, user=user, domain=domain, credentials=creds,
        expires=expires, contact=args.contact,
        pai=_resolve_pai(args, f"sip:{user}@{domain}"),
        pai_display=args.pai_display,
        timeout=args.timeout, user_agent_value=args.user_agent or "SIPX/1.0",
        extra_headers=_headers(args), dry_run=args.dry_run,
    )
    if ctx.explain:
        ctx.last_report = _report_register(ctx, args, result)
    _finish(ctx, args, result)


def cmd_invite(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    from_user = _need_user(ctx, args)
    auth_user = ctx.config.user or from_user
    # The From identity can be spoofed; Digest credentials must belong to a
    # real account.  Override with --auth user[:password].
    if getattr(args, "dry_run", False) and not ctx.config.password_for(auth_user):
        creds = None
    else:
        creds = _resolve_credentials(ctx, args, auth_user,
                                     prompt=not args.no_sdp)
    pai = _resolve_pai(args, f"sip:{from_user}@{domain}")

    rtp_stream = None
    duration = args.duration
    if args.rtp_stream is not None:
        state = ctx.require_state()
        rtp_stream = state.stream_by_index(args.rtp_stream)
        if rtp_stream is None:
            raise CliError(f"RTP stream #{args.rtp_stream} does not exist.")
        if args.rtp_wav or args.rtp_tone is not None:
            raise CliError("Use either --rtp-stream or --rtp-wav/--rtp-tone.")
        if duration <= 0:
            duration = max(0.02, rtp_stream.duration
                           or rtp_stream.count * 0.02)

    result = actions.place_call(
        host=host, port=port, ext=args.ext, from_user=from_user,
        domain=domain, credentials=creds, from_display=args.from_display,
        pai=pai, pai_display=args.pai_display, rpid=args.rpid, duration=duration,
        cancel_after=args.cancel_after, use_sdp=not args.no_sdp,
        payload_type=args.payload, timeout=args.timeout,
        user_agent_value=args.user_agent or "SIPX/1.0",
        extra_headers=_headers(args), record_path=args.record,
        rtp_wav=args.rtp_wav, rtp_tone=args.rtp_tone, dtmf=args.dtmf,
        rtp_loop=args.rtp_loop, rtp_stream=rtp_stream,
        dry_run=args.dry_run,
    )
    if ctx.explain:
        ctx.last_report = _report_invite(ctx, args, result,
                                          rtp_stream=rtp_stream,
                                          duration=duration)
    _finish(ctx, args, result)


def cmd_digest_leak(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    from_user = args.from_user or ctx.config.user or "sipx"
    realm = args.realm or domain

    if not args.dry_run and not args.yes:
        raise CliError("This test rings the phone and changes call state. "
                       "Re-run with --yes, or use --dry-run to preview it.")

    credentials = None
    if not args.no_auth and (args.auth or args.password or args.password_stdin):
        username = args.auth or from_user
        credentials = _resolve_credentials(ctx, args, username, prompt=False)

    result = leak.run_digest_leak(
        host=host, port=port, ext=args.ext, from_user=from_user,
        from_display=args.from_display, extra_headers=_headers(args),
        domain=domain, realm=realm, challenge_code=args.challenge,
        wait=args.wait, auth_wait=args.auth_wait, nonce=args.nonce,
        credentials=credentials, user_agent=args.user_agent or "SIPX/1.0",
        timeout=args.timeout,
        pcap_path=args.pcap_out or args.save_pcap,
        dry_run=args.dry_run,
        live=not args.json,
    )

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(leak.render_result(result))

    if args.hashcat_out:
        if result.hashcat:
            path = Path(args.hashcat_out)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(result.hashcat + "\n", encoding="utf-8")
            if not args.json:
                _print_ok(f"Hashcat line saved: {path}")
        elif not args.json:
            _print_warn("No Hashcat line was generated; the output file was not written.")

    ctx.last_report = None


def cmd_bye(ctx: Context, args) -> None:
    dialog = _resolve_dialog(ctx, args.dialog)
    role = args.role
    sender = dialog.party_for_role(role)
    default_user = sender.user or ctx.config.user
    if getattr(args, "dry_run", False) and not ctx.config.password_for(default_user):
        creds = None
    else:
        creds = _resolve_credentials(ctx, args, default_user)
    if args.peer or args.ruri:
        host = args.host  # peer contact / Request-URI decides the target
    else:
        host = args.host or ctx.config.host or None
    result = actions.send_bye(
        dialog, role=role, host=host, port=args.port or ctx.config.port,
        credentials=creds, pai=_resolve_pai(args, sender.uri),
        pai_display=args.pai_display,
        rpid=args.rpid, domain=args.domain or ctx.config.domain,
        cseq=args.cseq, ruri=args.ruri, peer=args.peer, reason=args.reason,
        timeout=args.timeout, user_agent_value=args.user_agent or "SIPX/1.0",
        extra_headers=_headers(args), dry_run=args.dry_run,
    )
    if ctx.explain:
        ctx.last_report = _report_bye(ctx, args, dialog, result)
    _finish(ctx, args, result)


def cmd_cancel(ctx: Context, args) -> None:
    dialog = _resolve_dialog(ctx, args.dialog)
    result = actions.send_cancel(
        dialog, role=args.role, host=args.host, port=args.port or ctx.config.port,
        pai=_resolve_pai(args, dialog.party_for_role(args.role).uri),
        pai_display=args.pai_display,
        domain=args.domain or ctx.config.domain, timeout=args.timeout,
        user_agent_value=args.user_agent or "SIPX/1.0",
        extra_headers=_headers(args), dry_run=args.dry_run,
    )
    if ctx.explain:
        ctx.last_report = _report_cancel(ctx, args, dialog, result)
    _finish(ctx, args, result)


def cmd_message(ctx: Context, args) -> None:
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    dialog = _resolve_dialog(ctx, args.dialog) if args.dialog else None
    default_user = args.from_user or (dialog.party_for_role(args.role).user if dialog
                                      else ctx.config.user)
    creds = _resolve_credentials(ctx, args, default_user)
    text = args.text
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    if text is None:
        text = "SIPX test message"
    to_user = args.to_user or (dialog.other_party(args.role).user if dialog else None)
    if not to_user:
        raise CliError("Specify --to <number> or --dialog <#>.")
    result = actions.send_message(
        host=host, port=port, to_user=to_user, from_user=default_user,
        domain=domain, text=text, credentials=creds, dialog=dialog,
        role=args.role, pai=_resolve_pai(args, f"sip:{default_user}@{domain}"),
        pai_display=args.pai_display,
        user_agent_value=args.user_agent or "SIPX/1.0", timeout=args.timeout,
        extra_headers=_headers(args), dry_run=args.dry_run,
    )
    if ctx.explain:
        if dialog is not None:
            ctx.last_report = _report_dialog_request(
                ctx, args, dialog, result,
                action="MESSAGE - in-dialog text",
                summary="Send a text message inside an existing dialog.",
            )
        else:
            ctx.last_report = _report_new_transaction(
                ctx, args, result,
                action="MESSAGE - new text",
                summary="Send a standalone text message (new transaction).",
            )
    _finish(ctx, args, result)


def cmd_refer(ctx: Context, args) -> None:
    dialog = _resolve_dialog(ctx, args.dialog)
    default_user = dialog.party_for_role(args.role).user or ctx.config.user
    if getattr(args, "dry_run", False) and not ctx.config.password_for(default_user):
        creds = None
    else:
        creds = _resolve_credentials(ctx, args, default_user)
    result = actions.send_refer(
        dialog, refer_to=args.refer_to, role=args.role, host=args.host,
        port=args.port or ctx.config.port, credentials=creds,
        domain=args.domain or ctx.config.domain or dialog_pbx_host(dialog, ""),
        user_agent_value=args.user_agent or "SIPX/1.0", timeout=args.timeout,
        extra_headers=_headers(args), dry_run=args.dry_run,
    )
    if ctx.explain:
        ctx.last_report = _report_dialog_request(
            ctx, args, dialog, result,
            action="REFER - call transfer",
            summary="Ask the peer to transfer the call to Refer-To.",
        )
    _finish(ctx, args, result)


def cmd_request(ctx: Context, args) -> None:
    dialog = _resolve_dialog(ctx, args.dialog) if args.dialog else None
    host = args.host or ctx.config.host
    if not host and dialog is not None:
        host = dialog_pbx_host(dialog, "")
    if not host:
        host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    default_user = args.from_user or (dialog.party_for_role(args.role).user if dialog
                                      else ctx.config.user)
    if not default_user:
        default_user = _need_user(ctx, args)
    if getattr(args, "dry_run", False) and not ctx.config.password_for(default_user):
        creds = None
    else:
        creds = _resolve_credentials(ctx, args, default_user)
    result = actions.send_generic(
        method=args.method, host=host, port=port, user=default_user,
        domain=domain, to_user=args.to_user, credentials=creds,
        body=args.body, content_type=args.content_type, dialog=dialog,
        role=args.role, ruri=args.ruri, cseq=args.cseq,
        pai=_resolve_pai(args, f"sip:{default_user}@{domain}"),
        pai_display=args.pai_display, rpid=args.rpid,
        extra_headers=_headers(args), user_agent_value=args.user_agent or "SIPX/1.0",
        timeout=args.timeout, dry_run=args.dry_run,
    )
    if ctx.explain:
        if dialog is not None:
            ctx.last_report = _report_dialog_request(
                ctx, args, dialog, result,
                action=f"{result.method} - in-dialog request",
                summary=f"Send {result.method} inside an existing dialog.",
            )
        else:
            ctx.last_report = _report_new_transaction(
                ctx, args, result,
                action=f"{result.method} - new request",
                summary=f"Send a standalone {result.method} request.",
            )
    _finish(ctx, args, result)


def cmd_auth_check(ctx: Context, args) -> None:
    method = getattr(args, "method", "OPTIONS")
    if method == "OPTIONS" and args.expires is not None:
        raise CliError("--expires applies only to REGISTER.")
    host = _need_host(ctx, args)
    port = args.port or ctx.config.port
    domain = args.domain or ctx.config.domain or host
    user = _need_user(ctx, args)
    creds = _resolve_credentials(ctx, args, user)
    if creds is None:
        raise CliError("For auth-check, specify --auth user:password, --password, or "
                       "--password-stdin; 'password <user>' can also show the password.")
    if creds.password is None:
        raise CliError("The password is empty.")
    if method == "REGISTER":
        if not args.dry_run:
            _print_warn("REGISTER may create, refresh, replace or remove an "
                        "account's Contact binding and interrupt incoming calls.")
        result = actions.send_register(
            host=host, port=port, user=user, domain=domain, credentials=creds,
            expires=120 if args.expires is None else args.expires,
            timeout=args.timeout, dry_run=args.dry_run,
            user_agent_value=args.user_agent or "SIPX/1.0",
            extra_headers=_headers(args),
        )
    else:
        result = actions.send_options(
            host=host, port=port, user=user, domain=domain, credentials=creds,
            timeout=args.timeout, dry_run=args.dry_run,
            user_agent_value=args.user_agent or "SIPX/1.0",
            extra_headers=_headers(args),
        )
    ui.print_result(result)
    failure = None
    if args.dry_run:
        _print_hint("Digest authentication was not tested (dry-run).")
    elif result.ok and result.authenticated:
        _print_ok(f"Digest authentication succeeded for {creds.username}.")
    elif result.ok:
        failure = ("The request succeeded without a Digest challenge; "
                   "the password was not verified.")
    else:
        failure = ("Digest authentication was not confirmed; inspect the "
                   "SIP response or timeout.")
    if args.show_secret:
        label = "password provided" if args.dry_run else "password used"
        print(C.grey(f"  ({label}: {creds.password})"))
    _save_result(ctx, args, result)
    if failure:
        raise CliError(failure)


# ---------------------------------------------------------------------------
# Commands: demo / config / help
# ---------------------------------------------------------------------------

def cmd_demo(ctx: Context, args) -> None:
    candidates = []
    if args.file:
        candidates.append(Path(args.file))
    if ctx.captures_dir.is_dir():
        candidates.extend(sorted(ctx.captures_dir.glob("*.pcap")))
        candidates.extend(sorted(ctx.captures_dir.glob("*.pcapng")))
    path = next((p for p in candidates if p.exists()), None)
    if path is None:
        _print_error("No sample pcap was found. Use --file or put a capture "
                     "in the captures directory.")
        return
    try:
        ctx.state = load_pcap(path, CaptureState(source=str(path)))
    except Exception as exc:
        _print_error(exc)
        return
    _print_ok(f"demo: {path}")
    _print_capture_summary(ctx.state)
    cmd_identities(ctx, SimpleNamespace(json=False))


def cmd_config(ctx: Context, args) -> None:
    if args.action == "path":
        print(ctx.config.loaded_from or ctx.config.path)
        return
    if args.action == "init":
        target = Path(args.path) if args.path else Path(ctx.config.path)
        path = Config.init_file(ctx.config, target, overwrite=args.overwrite)
        _print_ok(f"configuration: {path}")
        _print_hint("Set lab.host, lab.domain, lab.user, and remote.ssh.")
        return
    print(json.dumps(ctx.config.masked(), ensure_ascii=False, indent=2))


def cmd_help(ctx: Context, args) -> None:
    print(C.bold("Commands:"))
    for name, desc in COMMANDS:
        print(f"  {C.cyan(name.ljust(16))} {desc}")
    print(C.grey("\n  Details: <command> --help    Exit: exit / Ctrl+D"))


def cmd_exit(ctx: Context, args) -> None:
    raise SystemExit(0)


# ---------------------------------------------------------------------------
# Wizard
# ---------------------------------------------------------------------------

def _wizard_ns(**kwargs) -> SimpleNamespace:
    base = dict(
        host=None, port=0, domain=None, auth=None, password=None, no_auth=False,
        password_stdin=False, dry_run=False, user_agent=None,
        timeout=6.0, header=[], save_pcap=None, pai=None, pai_display=None,
        rpid=None, privacy=None, role="caller", reason=None, ruri=None,
        peer=False, cseq=None, dialog=None, user=None, expires=120, contact=None,
        deregister=False, ext=None, from_user=None, from_display=None,
        duration=0.0, cancel_after=None, no_sdp=False, payload=0, record=None,
        rtp_wav=None, rtp_tone=None, dtmf=None, rtp_loop=False, rtp_stream=None,
        to_user=None, text=None, file=None, refer_to=None, method=None,
        body="", content_type=None,
    )
    base.update(kwargs)
    return SimpleNamespace(**base)


def cmd_wizard(ctx: Context, args) -> None:
    print(ui.section("Packet builder"))
    state = ctx.state
    dialog = None
    if state and state.ordered_dialogs():
        print(ui.table(["#", "Call-ID", "state", "parties"],
                       [[d.index, short(d.call_id, 28), d.state,
                         f"{d.caller.label} -> {d.callee.label}"]
                        for d in state.ordered_dialogs()],
                       max_widths=[3, 30, 14, 50]))
        answer = ui.ask("SIP exchange # (Enter = new INVITE)", default="")
        if answer.strip().isdigit():
            dialog = _resolve_dialog(ctx, int(answer))
            if dialog.kind != "call":
                print(C.grey("  Registration exchanges cannot be used for "
                             "in-dialog actions; building a new request instead."))
                dialog = None
    method_options = [
        ("bye", "BYE - end a call early (spoof sender)"),
        ("cancel", "CANCEL - abort a pending INVITE"),
        ("invite", "INVITE - new call / spoof caller ID"),
        ("register", "REGISTER - registration / deregistration"),
        ("message", "MESSAGE - text message"),
        ("refer", "REFER - request a call transfer"),
    ]
    if dialog is None:
        method_options = [x for x in method_options if x[0] in ("invite", "register")]
    method = ui.choose("Method", method_options)

    if method in ("bye", "cancel", "refer") and dialog is None:
        _print_error("This method requires a call from a capture.")
        return
    role = "caller"
    if dialog is not None:
        role = ui.choose("Send as", [
            ("caller", f"caller: {dialog.caller.label}"),
            ("callee", f"callee: {dialog.callee.label}"),
        ])
    pai = None
    pai_display = None
    if method in ("bye", "invite", "register", "message"):
        pai_choice = ui.choose("P-Asserted-Identity", [
            ("none", "none"),
            ("auto", "auto (spoofed identity)"),
            ("custom", "custom number/URI"),
        ])
        if pai_choice == "auto":
            pai = "auto"
        elif pai_choice == "custom":
            pai = ui.ask("PAI (number or URI)")
            pai_display = ui.ask("PAI display name (Enter = none)", default="")
    use_auth = ui.ask_yes_no("Use Digest authentication?", default=False)
    auth = password = None
    if use_auth:
        auth = ui.ask("Digest username", default=ctx.config.user or None)
        password = ui.ask_password("Digest password: ")
    dry = ui.ask_yes_no("Preview without sending a SIP request (dry-run)?", default=True)

    ns = _wizard_ns(role=role, pai=pai, pai_display=pai_display,
                    auth=auth, password=password,
                    dry_run=dry, dialog=dialog.index if dialog else None)
    if method == "bye":
        ns.reason = ui.ask("Reason (Enter = none)", default="")
        cmd_bye(ctx, ns)
    elif method == "cancel":
        cmd_cancel(ctx, ns)
    elif method == "invite":
        ns.ext = ui.ask("Target extension", default="213")
        ns.from_user = ui.ask("Caller (number/URI)", default=ctx.config.user or None)
        ns.from_display = ui.ask("Caller ID name (Enter = none)", default="")
        mode = ui.choose("After the call is answered", [
            ("quick", "immediate BYE (quick test)"),
            ("media", "2 seconds of media, then BYE"),
            ("cancel", "CANCEL after 1 second if still ringing"),
        ])
        if mode == "media":
            ns.duration = 2.0
        elif mode == "cancel":
            ns.cancel_after = 1.0
        cmd_invite(ctx, ns)
    elif method == "register":
        ns.user = ui.ask("Account", default=ctx.config.user or None)
        ns.expires = int(ui.ask("Expires (0 = deregistration)", default="120"))
        cmd_register(ctx, ns)
    elif method == "message":
        ns.to_user = ui.ask("Recipient", default=(dialog.other_party(role).user if dialog else ""))
        ns.text = ui.ask("Text", default="SIPX test")
        cmd_message(ctx, ns)
    elif method == "refer":
        ns.refer_to = ui.ask("Refer-To (number/URI)", default="202")
        cmd_refer(ctx, ns)
    else:
        _print_warn("Unknown choice.")


# ---------------------------------------------------------------------------
# Shell
# ---------------------------------------------------------------------------

def _menu(ctx: Context) -> None:
    options = [
        ("1", "Load a pcap"),
        ("2", "Capture live traffic on the Asterisk VM (remote)"),
        ("3", "Capture live traffic locally"),
        ("4", "List calls and registrations"),
        ("5", "Show SIP exchange details"),
        ("6", "List RTP streams"),
        ("7", "Extract audio to WAV"),
        ("8", "Identity report"),
        ("9", "Packet builder"),
        ("10", "Configuration"),
        ("11", "Live monitoring and SIP exchange selection"),
        ("12", "Interact with captured SIP exchanges"),
        ("13", "Method enumeration (unauthenticated vs authenticated)"),
        ("14", "Extension enumeration (INVITE default, OPTIONS quiet)"),
        ("15", "Digest leak test (407 challenge on BYE)"),
        ("16", "Digest dictionary crack (Hashcat $sip$ + wordlist)"),
        ("0", "Exit"),
    ]
    print(ui.section("Menu"))
    for key, label in options:
        print(f"  {C.cyan(key.rjust(2))}  {label}")
    choice = ui.ask("Choice", default="0")
    if choice == "1":
        path = ui.ask("Path to pcap")
        _run_line(ctx, f'load "{path}"')
    elif choice == "2":
        _run_line(ctx, "sniff --remote")
    elif choice == "3":
        _run_line(ctx, "sniff")
    elif choice == "4":
        _run_line(ctx, "dialogs")
    elif choice == "5":
        n = ui.ask("SIP exchange #")
        _run_line(ctx, f"show {n}")
    elif choice == "6":
        _run_line(ctx, "streams")
    elif choice == "7":
        n = ui.ask("Stream #")
        out = ui.ask("Output WAV", default=str(ctx.captures_dir / f"stream_{n}.wav"))
        _run_line(ctx, f'audio {n} --out "{out}"')
    elif choice == "8":
        _run_line(ctx, "identities")
    elif choice == "9":
        _run_line(ctx, "wizard")
    elif choice == "10":
        _run_line(ctx, "config show")
    elif choice == "11":
        timeout = ui.ask("Monitor seconds", default="30")
        _run_line(ctx, f"monitor --timeout {timeout}")
    elif choice == "12":
        _run_line(ctx, "interact")
    elif choice == "13":
        _run_line(ctx, "methods --yes")
    elif choice == "14":
        selection = ui.ask("Extension range/list", default="100-999")
        method = ui.choose("Probe method", [
            ("INVITE", "INVITE - rings briefly, then CANCEL (default)"),
            ("OPTIONS", "OPTIONS - quiet scan, no ringing"),
        ])
        _run_line(ctx, f'extensions --extensions "{selection}" '
                       f'--method {method}')
    elif choice == "15":
        host = ui.ask("Phone IP/host", default=ctx.config.host or None)
        ext = ui.ask("Phone extension", default="213")
        realm = ui.ask("Digest realm", default=ctx.config.domain or host or "sipx")
        wait = ui.ask("Wait for hang-up (seconds)", default="60")
        _run_line(ctx, f'digest-leak --host "{host}" --ext "{ext}" '
                       f'--realm "{realm}" --wait {wait} --yes')
    elif choice == "16":
        source = ui.ask("Hashcat $sip$ hash or file").strip('"')
        wordlist = ui.ask("Wordlist file").strip('"')
        try:
            cmd_digest_crack(ctx, SimpleNamespace(
                hash=source, wordlist=wordlist, max_candidates=None,
                out=None, json=False, quiet=False))
        except CliError as exc:
            _print_error(exc)
    elif choice == "0":
        raise SystemExit(0)


def _run_line(ctx: Context, line: str) -> None:
    parser = ctx.parser
    assert parser is not None
    tokens = _split_args(line.strip())
    if not tokens:
        return
    if tokens[0] in ("exit", "quit"):
        raise SystemExit(0)
    if tokens[0] in ("clear", "cls"):
        os.system("cls" if os.name == "nt" else "clear")
        return
    if tokens[0] == "menu":
        _menu(ctx)
        return
    if tokens[0] == "explain":
        if len(tokens) > 1:
            ctx.explain = tokens[1].lower() not in ("off", "0", "no", "false")
        state = "ON" if ctx.explain else "OFF"
        print(C.grey(f"  Build reports are {state}."))
        return
    try:
        ns = parser.parse_args(tokens)
    except CliError as exc:
        _print_error(exc)
        return
    except SystemExit:
        return
    func = getattr(ns, "func", None)
    if func is None:
        _print_warn("Enter a command. 'help' lists the available commands.")
        return
    if func is cmd_shell:
        return
    try:
        func(ctx, ns)
    except KeyboardInterrupt:
        print(C.grey("\n  interrupted"))
    except CliError as exc:
        _print_error(exc)
    except SystemExit:
        raise
    except Exception as exc:  # keep the shell alive
        _print_error(f"{type(exc).__name__}: {exc}")
        if ctx.verbose:
            import traceback
            traceback.print_exc()


def cmd_shell(ctx: Context, args) -> None:
    print(ui.banner(__version__, lab_host=ctx.config.host,
                    lab_port=ctx.config.port, domain=ctx.config.domain))
    print(C.grey("  " + ctx.config.summary()))
    print(C.grey("  Build reports: " + ("ON (English)" if ctx.explain else "OFF")
                 + "  -  toggle with 'explain off' / 'explain on'"))
    if ctx.state is not None:
        _print_capture_summary(ctx.state)
    print(C.grey("  Type 'help' or 'menu'. Example: load captures/"
                 "session.pcapng"))
    if not ctx.config.host:
        print(C.yellow("  Target is not configured. Use --lab-host <IP>, "
                       "or run 'config init' and edit sipx.json."))
    while True:
        try:
            line = input(C.bold(C.cyan("sipx")) + C.grey("> "))
        except EOFError:
            print()
            break
        except KeyboardInterrupt:
            print(C.grey("\n  (Ctrl+C - type exit to quit)"))
            continue
        try:
            _run_line(ctx, line)
        except SystemExit:
            break


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except CliError as exc:
        _print_error(exc)
        return 2

    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR"):
        ui.C.enabled = False
    try:
        config = Config(args.config)
    except Exception as exc:
        _print_error(exc)
        return 2
    if args.lab_host:
        config.data.setdefault("lab", {})["host"] = args.lab_host
    if args.lab_port:
        config.data.setdefault("lab", {})["port"] = args.lab_port
    if args.lab_domain:
        config.data.setdefault("lab", {})["domain"] = args.lab_domain
    if args.lab_user:
        config.data.setdefault("lab", {})["user"] = args.lab_user

    ctx = Context(config=config, verbose=bool(args.verbose), parser=parser,
                  explain=not args.no_explain)
    save_dir = config.capture.get("save_dir")
    if save_dir:
        resolved = config.resolve_path(str(save_dir))
        if resolved:
            ctx.captures_dir = Path(resolved)
    if args.pcap:
        try:
            ctx.state = load_pcap(args.pcap, CaptureState(source=args.pcap))
        except Exception as exc:
            _print_error(exc)
            return 2
    func = getattr(args, "func", None)
    if func is None:
        args.func = cmd_shell
        func = cmd_shell
    try:
        func(ctx, args)
    except CliError as exc:
        _print_error(exc)
        return 1
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) else 0
    except KeyboardInterrupt:
        print()
        return 130
    except Exception as exc:  # noqa: BLE001 - keep the CLI friendly
        _print_error(f"{type(exc).__name__}: {exc}")
        if ctx.verbose:
            import traceback
            traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
