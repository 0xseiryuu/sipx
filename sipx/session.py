"""Helpers for the live/interactive call-selection workflow."""

from __future__ import annotations

from pathlib import Path

from .capture import write_sip_pcap
from .dialogs import CaptureState, SipDialog
from .sipmsg import short


def dialog_rtp_count(state: CaptureState, dialog: SipDialog) -> int:
    ports = {party.media_port for party in (dialog.caller, dialog.callee)
             if party.media_port}
    if not ports:
        return 0
    return sum(stream.count for stream in list(state.rtp_streams.values())
               if stream.src_port in ports or stream.dst_port in ports)


def live_rows(state: CaptureState) -> list[list[str]]:
    """Rows for the capture-time dashboard (does not finalize the state)."""
    dialogs = sorted(list(state.dialogs.values()), key=lambda d: d.start_time or 0)
    rows = []
    for index, dialog in enumerate(dialogs, 1):
        rows.append([
            str(index), dialog.kind, short(dialog.call_id, 24),
            dialog.state,
            f"{dialog.caller.label} -> {dialog.callee.label}",
            str(len(dialog.messages)),
            str(dialog_rtp_count(state, dialog)),
            f"{dialog.duration:.1f}s" if dialog.kind == "call" else "-",
        ])
    return rows


def call_rows(state: CaptureState) -> list[list[str]]:
    state.finalize()
    rows = []
    for dialog in state.ordered_dialogs():
        rows.append([
            str(dialog.index), dialog.kind, short(dialog.call_id, 28),
            dialog.state,
            f"{dialog.caller.label} -> {dialog.callee.label}",
            str(len(dialog.messages)),
            str(len(dialog.rtp_streams)),
            f"{dialog.duration:.1f}s" if dialog.kind == "call" else "-",
            "yes" if dialog.caller.tag and dialog.callee.tag else "no",
        ])
    return rows


def streams_for_dialog(state: CaptureState, dialog: SipDialog):
    state.finalize()
    return dialog.rtp_streams


def global_stream_index(state: CaptureState, stream) -> int | None:
    for index, candidate in enumerate(state.ordered_streams(), 1):
        if candidate is stream:
            return index
    return None


def available_actions(dialog: SipDialog) -> list[str]:
    actions = ["detail", "identities", "streams", "savepcap", "json"]
    if any(message.auth_header for message in dialog.messages):
        actions.append("hashcat")
    if dialog.kind == "call":
        if dialog.rtp_streams:
            actions.extend(["audio", "replay_invite", "replay_rtp"])
        if dialog.caller.tag and dialog.callee.tag:
            actions.extend(["bye", "message", "refer"])
        if (dialog.pending_invite is not None
                or dialog.state in ("calling", "ringing", "early", "challenged")):
            actions.append("cancel")
    actions.extend(["template_invite", "another"])
    return actions


def save_dialog_pcap(path: str | Path, dialog: SipDialog) -> tuple[int, int]:
    entries: list[tuple[float, str, str, int, int, bytes]] = []
    for message in dialog.messages:
        entries.append((message.timestamp, message.src, message.dst,
                        message.src_port, message.dst_port, message.raw))
    rtp_packets = 0
    for stream in dialog.rtp_streams:
        for packet in stream.packets:
            entries.append((packet.arrived_at, packet.src or stream.src,
                            packet.dst or stream.dst,
                            packet.src_port or stream.src_port,
                            packet.dst_port or stream.dst_port, packet.raw))
            rtp_packets += 1
    entries.sort(key=lambda item: item[0])
    write_sip_pcap(path, entries)
    return len(dialog.messages), rtp_packets


def dialog_json(dialog: SipDialog) -> dict[str, object]:
    data = dialog.to_dict()
    data["rtp_streams"] = [
        {
            "src": stream.src, "src_port": stream.src_port,
            "dst": stream.dst, "dst_port": stream.dst_port,
            "codec": stream.codec, **stream.stats(),
        }
        for stream in dialog.rtp_streams
    ]
    return data
