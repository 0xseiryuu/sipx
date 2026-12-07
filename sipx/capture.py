"""Packet capture backends: pcap files, local Npcap/libpcap and remote tcpdump.

The remote backend is useful for the PS3 lab VM: the tool runs on the analyst
workstation, while tcpdump runs on the Asterisk VM and streams a pcap over SSH
(plink on Windows, OpenSSH on Linux/macOS).
"""

from __future__ import annotations

import os
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from .dialogs import CaptureState
from .rtp import looks_like_rtp, parse_rtp
from .sipmsg import looks_like_sip, parse_sip

try:  # scapy is the only third-party dependency
    from scapy.all import (AsyncSniffer, IP, IPv6, TCP, UDP, PcapReader,
                           PcapWriter, Raw, conf)
except Exception as exc:  # pragma: no cover - import error is reported by CLI
    AsyncSniffer = IP = IPv6 = TCP = UDP = PcapReader = PcapWriter = Raw = None
    conf = None
    SCAPY_ERROR = exc
else:
    SCAPY_ERROR = None


SIP_PORTS = {5060, 5061, 5070, 5080}


def require_scapy() -> None:
    if SCAPY_ERROR is not None:
        raise RuntimeError(
            "Scapy is required for capture. Install it with: pip install scapy\n"
            f"Import error: {SCAPY_ERROR}"
        )


def local_interfaces() -> list[dict[str, object]]:
    require_scapy()
    result: list[dict[str, object]] = []
    for iface in conf.ifaces.values():
        raw_ips = getattr(iface, "ips", None) or {}
        if isinstance(raw_ips, dict):
            ips = [str(ip) for family in (4, 6) for ip in raw_ips.get(family, [])]
        else:
            ips = [str(ip) for ip in raw_ips]
        result.append({
            "name": iface.name,
            "pcap_name": getattr(iface, "network_name", "") or iface.name,
            "description": getattr(iface, "description", "") or "",
            "mac": getattr(iface, "mac", "") or "",
            "ips": ips,
            "index": getattr(iface, "index", ""),
        })
    result.sort(key=lambda item: (not item["ips"], str(item["name"]).lower()))
    return result


def default_interface() -> str | None:
    require_scapy()
    try:
        iface = conf.iface
        return iface.name if iface else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Packet processing
# ---------------------------------------------------------------------------

SipCallback = Callable[[object, CaptureState], None]
RtpCallback = Callable[[object, CaptureState], None]


def _ip_layer(pkt):
    if IP is not None and IP in pkt:
        return pkt[IP]
    if IPv6 is not None and IPv6 in pkt:
        return pkt[IPv6]
    return None


def process_packet(pkt, state: CaptureState, *, on_sip: SipCallback | None = None,
                   on_rtp: RtpCallback | None = None,
                   rtp_enabled: bool = True) -> str:
    """Classify one scapy packet, update state and return ``sip``/``rtp``/``other``."""
    timestamp = float(getattr(pkt, "time", 0.0) or 0.0)
    ip = _ip_layer(pkt)
    if ip is None:
        state.count_other(timestamp)
        return "other"
    src, dst = ip.src, ip.dst
    if UDP is not None and UDP in pkt:
        udp = pkt[UDP]
        payload = bytes(udp.payload)
        sport, dport = int(udp.sport), int(udp.dport)
        if payload:
            if looks_like_sip(payload):
                msg = parse_sip(payload, src=src, dst=dst, src_port=sport,
                                dst_port=dport, timestamp=timestamp,
                                index=state.packets + 1)
                if msg is not None:
                    dialog = state.ingest_sip(msg)
                    if on_sip:
                        on_sip(msg, state)
                    return "sip"
            if rtp_enabled and _is_rtp_candidate(payload, sport, dport, state):
                rtp = parse_rtp(payload, arrived_at=timestamp, src=src, dst=dst,
                                src_port=sport, dst_port=dport)
                if rtp is not None:
                    state.ingest_rtp(rtp)
                    if on_rtp:
                        on_rtp(rtp, state)
                    return "rtp"
    elif TCP is not None and TCP in pkt:
        tcp = pkt[TCP]
        payload = bytes(tcp.payload)
        if payload and looks_like_sip(payload):
            msg = parse_sip(payload, src=src, dst=dst, src_port=int(tcp.sport),
                            dst_port=int(tcp.dport), timestamp=timestamp,
                            index=state.packets + 1)
            if msg is not None:
                state.ingest_sip(msg)
                if on_sip:
                    on_sip(msg, state)
                return "sip"
    state.count_other(timestamp)
    return "other"


def _is_rtp_candidate(payload: bytes, sport: int, dport: int, state: CaptureState) -> bool:
    if not looks_like_rtp(payload):
        return False
    payload_type = payload[1] & 0x7F
    # Ports explicitly advertised in SDP are the strongest signal.
    known_media = False
    if state is not None:
        for dialog in state.dialogs.values():
            for party in (dialog.caller, dialog.callee):
                if party.media_port in (sport, dport):
                    known_media = True
                    break
            if known_media:
                break
    if known_media:
        return True
    # Avoid classifying DNS/NTP/mDNS/DHCP/SSDP as RTP on generic "udp" captures.
    if sport < 1024 or dport < 1024:
        return False
    if {sport, dport} & {53, 67, 68, 123, 137, 138, 161, 162, 1900, 5353, 5355}:
        return False
    if payload_type < 96:
        return True
    # Dynamic payload types (telephone-event, Opus, …) are accepted only when
    # the port was advertised in SDP, or for an RFC 4733 telephone-event shape.
    if len(payload) >= 16:
        media = payload[12:]
        if len(media) == 4:
            event = media[0]
            flags = media[1]
            duration = int.from_bytes(media[2:4], "big")
            if event <= 15 and flags in (0x0A, 0x8A) and 0 < duration <= 8000:
                return True
    return False


# ---------------------------------------------------------------------------
# File input
# ---------------------------------------------------------------------------

def load_pcap(path: str | Path, state: CaptureState | None = None, *,
              on_sip: SipCallback | None = None, on_rtp: RtpCallback | None = None,
              rtp_enabled: bool = True) -> CaptureState:
    require_scapy()
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    if state is None:
        state = CaptureState(source=str(path))
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            process_packet(pkt, state, on_sip=on_sip, on_rtp=on_rtp,
                           rtp_enabled=rtp_enabled)
    state.finalize()
    return state


# ---------------------------------------------------------------------------
# Local live capture
# ---------------------------------------------------------------------------

def sniff_local(state: CaptureState, *, iface: str | None = None, bpf: str = "udp",
                count: int = 0, timeout: float | None = None,
                save_path: str | Path | None = None, append: bool = False,
                on_sip: SipCallback | None = None,
                on_rtp: RtpCallback | None = None,
                rtp_enabled: bool = True,
                on_packet: Callable[[object], None] | None = None,
                stop_event: threading.Event | None = None) -> CaptureState:
    require_scapy()
    if iface is None:
        iface = default_interface()
    writer = (PcapWriter(str(save_path), append=append, sync=True)
              if save_path else None)
    seen = {"n": 0}

    def callback(pkt):
        seen["n"] += 1
        if writer:
            writer.write(pkt)
        if on_packet:
            on_packet(pkt)
        process_packet(pkt, state, on_sip=on_sip, on_rtp=on_rtp,
                       rtp_enabled=rtp_enabled)

    sniffer = AsyncSniffer(iface=iface, filter=bpf, prn=callback, store=False)
    started = time.monotonic()
    try:
        sniffer.start()
        while getattr(sniffer, "running", False):
            if stop_event is not None and stop_event.is_set():
                break
            if count and seen["n"] >= count:
                break
            if timeout and time.monotonic() - started >= timeout:
                break
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        if getattr(sniffer, "running", False):
            try:
                sniffer.stop()
            except Exception:
                pass
        if writer:
            writer.close()
        state.finalize()
    return state


# ---------------------------------------------------------------------------
# Remote tcpdump capture
# ---------------------------------------------------------------------------

def _find_plink(explicit: str | None = None) -> str | None:
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("SIPX_PLINK"):
        candidates.append(os.environ["SIPX_PLINK"])
    candidates.extend([
        r"C:\Program Files\PuTTY\plink.exe",
        r"C:\Program Files (x86)\PuTTY\plink.exe",
    ])
    found = shutil.which("plink")
    if found:
        candidates.append(found)
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


def _ssh_command(target: str, *, key: str | None, password: str | None,
                 plink: str | None) -> list[str]:
    if sys.platform.startswith("win"):
        exe = _find_plink(plink)
        if not exe:
            raise RuntimeError(
                "plink.exe was not found. Install PuTTY or set remote.plink in sipx.json."
            )
        command = [exe, "-batch"]
        if key:
            command += ["-i", key]
        elif password:
            command += ["-pw", password]
        command.append(target)
        return command
    command = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
    if key:
        command += ["-i", key]
    command.append(target)
    return command


def remote_capture_command(target: str, *, key: str | None = None,
                           password: str | None = None, plink: str | None = None,
                           iface: str = "any", bpf: str = "udp",
                           count: int = 0, sudo: bool = True) -> list[str]:
    prefix = _ssh_command(target, key=key, password=password, plink=plink)
    dump = ["tcpdump", "-i", iface, "-U", "-n", "-w", "-"]
    if count:
        dump += ["-c", str(count)]
    if bpf:
        dump.append(bpf)
    remote = " ".join(shlex.quote(part) for part in dump)
    if sudo:
        remote = "sudo -n " + remote
    return prefix + [remote]


def sniff_remote(state: CaptureState, *, target: str, key: str | None = None,
                 password: str | None = None, plink: str | None = None,
                 iface: str = "any", bpf: str = "udp", count: int = 0,
                 timeout: float | None = None,
                 save_path: str | Path | None = None, append: bool = False,
                 on_sip: SipCallback | None = None,
                 on_rtp: RtpCallback | None = None,
                 rtp_enabled: bool = True,
                 on_packet: Callable[[object], None] | None = None,
                 verbose: bool = True,
                 stop_event: threading.Event | None = None,
                 sudo: bool = True) -> CaptureState:
    require_scapy()
    command = remote_capture_command(target, key=key, password=password, plink=plink,
                                     iface=iface, bpf=bpf, count=count, sudo=sudo)
    if verbose:
        shown = list(command[:-1])
        if "-pw" in shown:
            index = shown.index("-pw")
            if index + 1 < len(shown):
                shown[index + 1] = "***"
        print("Remote capture:", " ".join(shown), "<remote tcpdump>")
    proc = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, bufsize=0,
    )
    writer = PcapWriter(str(save_path), append=append, sync=True) if save_path else None
    timer = None
    if timeout:
        timer = threading.Timer(timeout, _terminate, args=(proc,))
        timer.daemon = True
        timer.start()
    finished = threading.Event()

    def stop_watcher() -> None:
        while not finished.wait(0.2):
            if stop_event is not None and stop_event.is_set():
                _terminate(proc)
                return

    if stop_event is not None:
        threading.Thread(target=stop_watcher, daemon=True).start()
    stderr_tail = b""
    try:
        reader = PcapReader(proc.stdout)
        for pkt in reader:
            if writer:
                writer.write(pkt)
            if on_packet:
                on_packet(pkt)
            process_packet(pkt, state, on_sip=on_sip, on_rtp=on_rtp,
                           rtp_enabled=rtp_enabled)
            if stop_event is not None and stop_event.is_set():
                break
    except KeyboardInterrupt:
        pass
    except EOFError:
        pass
    except Exception as exc:
        if verbose:
            print(f"Capture stream ended: {exc}")
    finally:
        finished.set()
        if timer:
            timer.cancel()
        _terminate(proc)
        try:
            _, stderr_tail = proc.communicate(timeout=4)
        except Exception:
            pass
        if writer:
            writer.close()
        state.finalize()
        if verbose and stderr_tail:
            text = stderr_tail.decode("utf-8", "replace").strip()
            if text:
                print("tcpdump:", text.splitlines()[-1])
    return state


def _terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Writing a pcap of crafted traffic
# ---------------------------------------------------------------------------

def write_sip_pcap(path: str | Path, messages: list[tuple[float, str, str, int, int, bytes]]) -> None:
    """Write crafted SIP messages as Ethernet/IP/UDP/Raw frames.

    Each tuple is ``(timestamp, src_ip, dst_ip, src_port, dst_port, payload)``.
    """
    require_scapy()
    from scapy.layers.l2 import Ether
    with PcapWriter(str(path), append=False, sync=True) as writer:
        for timestamp, src, dst, sport, dport, payload in messages:
            pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                   / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
                   / Raw(load=payload))
            pkt.time = timestamp
            writer.write(pkt)
