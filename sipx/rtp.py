"""RTP parsing, stream statistics and G.711 audio extraction."""

from __future__ import annotations

import array
import math
import struct
import sys
import wave
from dataclasses import dataclass, field
from pathlib import Path

from .sipmsg import short


# ---------------------------------------------------------------------------
# G.711 codecs (audioop was removed from Python 3.13, so keep local tables)
# ---------------------------------------------------------------------------

def _ulaw_decode_sample(value: int) -> int:
    value = (~value) & 0xFF
    exponent = (value >> 4) & 0x07
    mantissa = value & 0x0F
    sample = ((mantissa << 3) + 0x84) << exponent
    sample -= 0x84
    return -sample if value & 0x80 else sample


def _alaw_decode_sample(value: int) -> int:
    value ^= 0x55
    exponent = (value >> 4) & 0x07
    mantissa = value & 0x0F
    if exponent == 0:
        sample = (mantissa << 4) + 8
    elif exponent == 1:
        sample = (mantissa << 4) + 0x108
    else:
        sample = ((mantissa << 4) + 0x108) << (exponent - 1)
    return sample if value & 0x80 else -sample


def _pcm16_to_ulaw(sample: int) -> int:
    BIAS = 0x84
    CLIP = 32635
    sign = 0x80 if sample < 0 else 0
    if sample < 0:
        sample = -sample
    if sample > CLIP:
        sample = CLIP
    sample += BIAS
    exponent = 7
    mask = 0x4000
    while exponent > 0 and not (sample & mask):
        exponent -= 1
        mask >>= 1
    mantissa = (sample >> (exponent + 3)) & 0x0F
    return (~(sign | (exponent << 4) | mantissa)) & 0xFF


def _pcm16_to_alaw(sample: int) -> int:
    sign = 0x80 if sample >= 0 else 0
    if sample >= 0:
        mask = 0xD5
    else:
        sample = -sample - 1
        mask = 0x55
    if sample > 32767:
        sample = 32767
    if sample >= 256:
        exponent = 7
        mask2 = 0x4000
        while exponent > 0 and not (sample & mask2):
            exponent -= 1
            mask2 >>= 1
        mantissa = (sample >> (exponent + 3)) & 0x0F
        code = (exponent << 4) | mantissa
    else:
        code = sample >> 4
    return code ^ mask


ULAW_TABLE = tuple(_ulaw_decode_sample(i) for i in range(256))
ALAW_TABLE = tuple(_alaw_decode_sample(i) for i in range(256))


def ulaw_to_pcm(data: bytes) -> bytes:
    out = bytearray()
    for value in data:
        out += struct.pack("<h", ULAW_TABLE[value])
    return bytes(out)


def alaw_to_pcm(data: bytes) -> bytes:
    out = bytearray()
    for value in data:
        out += struct.pack("<h", ALAW_TABLE[value])
    return bytes(out)


def pcm_to_ulaw(data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data) - 1, 2):
        sample = struct.unpack_from("<h", data, i)[0]
        out.append(_pcm16_to_ulaw(sample))
    return bytes(out)


def pcm_to_alaw(data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data) - 1, 2):
        sample = struct.unpack_from("<h", data, i)[0]
        out.append(_pcm16_to_alaw(sample))
    return bytes(out)


# ---------------------------------------------------------------------------
# RTP
# ---------------------------------------------------------------------------

@dataclass
class RtpPacket:
    raw: bytes
    version: int
    padding: bool
    extension: bool
    marker: bool
    payload_type: int
    sequence: int
    timestamp: int
    ssrc: int
    payload: bytes
    arrived_at: float = 0.0
    src: str = ""
    dst: str = ""
    src_port: int = 0
    dst_port: int = 0


def parse_rtp(data: bytes, *, arrived_at: float = 0.0, src: str = "", dst: str = "",
              src_port: int = 0, dst_port: int = 0) -> RtpPacket | None:
    if len(data) < 12:
        return None
    b0, b1 = data[0], data[1]
    version = b0 >> 6
    if version != 2:
        return None
    padding = bool(b0 & 0x20)
    extension = bool(b0 & 0x10)
    csrc_count = b0 & 0x0F
    marker = bool(b1 & 0x80)
    payload_type = b1 & 0x7F
    sequence, timestamp, ssrc = struct.unpack("!HII", data[2:12])
    offset = 12 + 4 * csrc_count
    if extension:
        if len(data) < offset + 4:
            return None
        ext_len = struct.unpack("!H", data[offset + 2:offset + 4])[0]
        offset += 4 + 4 * ext_len
    if offset > len(data):
        return None
    end = len(data)
    if padding and end > offset:
        pad = data[-1]
        if 0 < pad <= end - offset:
            end -= pad
    payload = data[offset:end]
    return RtpPacket(raw=data, version=version, padding=padding, extension=extension,
                     marker=marker, payload_type=payload_type, sequence=sequence,
                     timestamp=timestamp, ssrc=ssrc, payload=payload,
                     arrived_at=arrived_at, src=src, dst=dst, src_port=src_port,
                     dst_port=dst_port)


def looks_like_rtp(data: bytes) -> bool:
    if len(data) < 12:
        return False
    return (data[0] >> 6) == 2


@dataclass
class RtpStream:
    src: str
    src_port: int
    dst: str
    dst_port: int
    ssrc: int
    packets: list[RtpPacket] = field(default_factory=list)
    dialog_id: int | None = None
    codec: str = ""
    clock_rate: int = 8000
    payload_types: dict[int, int] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, int, str, int, int]:
        return (self.src, self.src_port, self.dst, self.dst_port, self.ssrc)

    @property
    def count(self) -> int:
        return len(self.packets)

    @property
    def first_time(self) -> float:
        return self.packets[0].arrived_at if self.packets else 0.0

    @property
    def last_time(self) -> float:
        return self.packets[-1].arrived_at if self.packets else 0.0

    @property
    def duration(self) -> float:
        if len(self.packets) < 2:
            return 0.0
        first, last = self.packets[0], self.packets[-1]
        delta = (last.timestamp - first.timestamp) & 0xFFFFFFFF
        if delta >= 0x80000000:
            delta -= 0x100000000
        if self.clock_rate:
            return abs(delta) / self.clock_rate
        return max(0.0, last.arrived_at - first.arrived_at)

    @property
    def primary_payload_type(self) -> int:
        if not self.payload_types:
            return 0
        # Ignore telephone-event (usually 101) and comfort noise.
        candidates = [(pt, n) for pt, n in self.payload_types.items() if pt not in (13, 101)]
        if not candidates:
            candidates = list(self.payload_types.items())
        return max(candidates, key=lambda item: item[1])[0]

    def update_codec(self) -> None:
        pt = self.primary_payload_type
        if pt == 0:
            self.codec, self.clock_rate = "PCMU/8000", 8000
        elif pt == 8:
            self.codec, self.clock_rate = "PCMA/8000", 8000
        elif pt == 9:
            self.codec, self.clock_rate = "G722/8000", 8000
        elif pt == 18:
            self.codec, self.clock_rate = "G729/8000", 8000
        elif pt == 101:
            self.codec, self.clock_rate = "telephone-event/8000", 8000
        elif not self.codec:
            self.codec = f"PT {pt}"

    def add(self, packet: RtpPacket) -> None:
        self.packets.append(packet)
        self.payload_types[packet.payload_type] = self.payload_types.get(packet.payload_type, 0) + 1
        self.update_codec()

    def stats(self) -> dict[str, float | int | str]:
        if not self.packets:
            return {"packets": 0}
        sequences = [p.sequence for p in self.packets]
        first_seq, last_seq = sequences[0], sequences[-1]
        span = (last_seq - first_seq) & 0xFFFF
        expected = span + 1
        unique = len(set(sequences))
        lost = max(0, expected - unique)
        duplicates = len(sequences) - unique
        out_of_order = sum(1 for a, b in zip(sequences, sequences[1:])
                           if ((b - a) & 0xFFFF) > 0x8000)
        return {
            "packets": len(self.packets),
            "bytes": sum(len(p.payload) for p in self.packets),
            "first_seq": first_seq,
            "last_seq": last_seq,
            "expected": expected,
            "lost": lost,
            "lost_pct": round(100.0 * lost / expected, 2) if expected else 0.0,
            "duplicates": duplicates,
            "out_of_order": out_of_order,
            "duration": round(self.duration, 3),
            "ssrc": f"0x{self.ssrc:08x}",
            "codec": self.codec or "-",
            "payload_types": self.payload_types,
        }

    def to_wav(self, path: str | Path, *, max_seconds: float | None = None) -> dict[str, object]:
        """Decode G.711 payloads into an 8 kHz mono 16-bit WAV file."""
        path = Path(path)
        payload_type = self.primary_payload_type
        if payload_type == 0:
            decode = ulaw_to_pcm
        elif payload_type == 8:
            decode = alaw_to_pcm
        else:
            raise ValueError(f"Only G.711 PCMU/PCMA can be decoded (stream uses {self.codec or payload_type})")
        packets = sorted(self.packets, key=lambda p: p.sequence)
        if not packets:
            raise ValueError("Empty RTP stream")
        pcm = bytearray()
        frames_written = 0
        max_frames = int(max_seconds * 8000) if max_seconds else None
        previous_ts = None
        for packet in packets:
            if max_frames is not None and frames_written >= max_frames:
                break
            if packet.payload_type != payload_type:
                continue
            if previous_ts is not None:
                gap = (packet.timestamp - previous_ts) & 0xFFFFFFFF
                if 0 < gap < 8000 * 2:  # insert at most two seconds of silence
                    silence_frames = gap
                    if max_frames is not None:
                        silence_frames = min(silence_frames, max_frames - frames_written)
                    pcm += b"\x00\x00" * silence_frames
                    frames_written += silence_frames
            decoded = decode(packet.payload)
            if max_frames is not None:
                remaining = max_frames - frames_written
                if remaining <= 0:
                    break
                decoded = decoded[: remaining * 2]
            pcm += decoded
            frames_written += len(decoded) // 2
            previous_ts = (packet.timestamp + len(packet.payload)) & 0xFFFFFFFF
        path.parent.mkdir(parents=True, exist_ok=True)
        with wave.open(str(path), "wb") as wav:
            wav.setnchannels(1)
            wav.setsampwidth(2)
            wav.setframerate(8000)
            wav.writeframes(bytes(pcm))
        return {"path": str(path), "frames": frames_written,
                "seconds": round(frames_written / 8000.0, 3),
                "bytes": path.stat().st_size, "codec": self.codec or f"PT {payload_type}"}

    def summary(self) -> str:
        return (f"{self.src}:{self.src_port} -> {self.dst}:{self.dst_port} "
                f"SSRC {self.ssrc:08x} {self.codec or '-'} {self.count} pkts "
                f"{self.duration:.1f}s")


# ---------------------------------------------------------------------------
# RTP generation (lab media, DTMF and silence)
# ---------------------------------------------------------------------------

def build_rtp_packet(payload_type: int, sequence: int, timestamp: int, ssrc: int,
                     payload: bytes, *, marker: bool = False) -> bytes:
    b0 = 0x80
    b1 = (0x80 if marker else 0x00) | (payload_type & 0x7F)
    return struct.pack("!BBHII", b0, b1, sequence & 0xFFFF,
                       timestamp & 0xFFFFFFFF, ssrc & 0xFFFFFFFF) + payload


def silence_payload(payload_type: int = 0, samples: int = 160) -> bytes:
    if payload_type == 8:
        return bytes([0xD5] * samples)
    return bytes([0xFF] * samples)


def dtmf_payloads(digits: str, *, payload_type: int = 101, duration_ms: int = 160,
                  gap_ms: int = 80, clock_rate: int = 8000) -> list[bytes]:
    """Return RFC 4733 telephone-event payloads for a digit string."""
    events = {
        "0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7,
        "8": 8, "9": 9, "*": 10, "#": 11, "A": 12, "B": 13, "C": 14, "D": 15,
    }
    result: list[bytes] = []
    for digit in digits.upper():
        if digit not in events:
            continue
        event = events[digit]
        duration = int(duration_ms * clock_rate / 1000)
        # Start packet, continuation packets, then end packet.
        first = struct.pack("!BBH", event, 0x0A, duration)
        result.append(first)
        remaining = duration - (clock_rate // 50)
        step = clock_rate // 50
        while remaining > 0:
            chunk = min(step, remaining)
            result.append(struct.pack("!BBH", event, 0x0A, duration - remaining + chunk))
            remaining -= chunk
        result.append(struct.pack("!BBH", event, 0x8A, duration))
        # A gap between digits would be expressed by the next packet's RTP
        # timestamp, not by duplicating the final event packet.
    return result


def _pcm16_samples(raw: bytes, width: int, channels: int) -> array.array:
    """Convert WAV bytes to native-order 16-bit mono samples."""
    if width == 2:
        samples = array.array("h")
        samples.frombytes(raw)
        if sys.byteorder == "big":
            samples.byteswap()
    elif width == 1:
        samples = array.array("h", ((value - 128) << 8 for value in raw))
    elif width == 3:
        samples = array.array("h")
        for offset in range(0, len(raw) - 2, 3):
            value = int.from_bytes(raw[offset:offset + 3], "little")
            if value & 0x800000:
                value -= 0x1000000
            samples.append(value >> 8)
    elif width == 4:
        wide = array.array("i")
        if wide.itemsize != 4:
            raise ValueError("Unsupported 32-bit WAV sample format")
        wide.frombytes(raw)
        if sys.byteorder == "big":
            wide.byteswap()
        samples = array.array("h", (value >> 16 for value in wide))
    else:
        raise ValueError(f"Unsupported WAV sample width: {width * 8} bits")

    if channels <= 1:
        return samples
    mono = array.array("h")
    frames = len(samples) // channels
    for frame in range(frames):
        start = frame * channels
        mono.append(sum(samples[start:start + channels]) // channels)
    return mono


def _resample_samples(samples: array.array, source_rate: int,
                      target_rate: int = 8000) -> array.array:
    if source_rate == target_rate or not samples:
        return samples
    if source_rate <= 0:
        raise ValueError("Invalid WAV sample rate")
    ratio = source_rate / target_rate
    count = int(len(samples) / ratio)
    result = array.array("h")
    last = len(samples) - 1
    for index in range(count):
        position = index * ratio
        left = int(position)
        fraction = position - left
        first = samples[left]
        second = samples[min(left + 1, last)]
        result.append(int(first + (second - first) * fraction))
    return result


def load_wav_pcm(path: str | Path, *, target_rate: int = 8000) -> tuple[bytes, int]:
    """Load a WAV file as mono 16-bit little-endian PCM at ``target_rate``."""
    path = Path(path)
    with wave.open(str(path), "rb") as wav:
        if wav.getcomptype() != "NONE":
            raise ValueError("Compressed WAV files are not supported")
        channels = wav.getnchannels()
        width = wav.getsampwidth()
        rate = wav.getframerate()
        raw = wav.readframes(wav.getnframes())
    samples = _pcm16_samples(raw, width, channels)
    samples = _resample_samples(samples, rate, target_rate)
    if sys.byteorder == "big":
        samples.byteswap()
    return samples.tobytes(), target_rate


def _encode_g711_frames(pcm: bytes, payload_type: int,
                        frame_samples: int = 160) -> list[bytes]:
    if payload_type == 0:
        encoded = pcm_to_ulaw(pcm)
        silence = 0xFF
    elif payload_type == 8:
        encoded = pcm_to_alaw(pcm)
        silence = 0xD5
    else:
        raise ValueError("Only G.711 PCMU (0) and PCMA (8) can be encoded")
    if frame_samples <= 0:
        raise ValueError("frame_samples must be positive")
    frames = []
    for offset in range(0, len(encoded), frame_samples):
        chunk = encoded[offset:offset + frame_samples]
        if len(chunk) < frame_samples:
            chunk += bytes([silence]) * (frame_samples - len(chunk))
        frames.append(chunk)
    return frames


def wav_payloads(path: str | Path, payload_type: int = 0,
                 frame_samples: int = 160) -> list[bytes]:
    pcm, _rate = load_wav_pcm(path)
    return _encode_g711_frames(pcm, payload_type, frame_samples)


def tone_pcm(frequency: float, seconds: float, *,
             amplitude: float = 0.4, rate: int = 8000) -> bytes:
    if seconds <= 0:
        return b""
    amplitude = max(0.0, min(1.0, amplitude))
    count = int(seconds * rate)
    samples = array.array(
        "h",
        (int(32767 * amplitude * math.sin(2 * math.pi * frequency * i / rate))
         for i in range(count)),
    )
    if sys.byteorder == "big":
        samples.byteswap()
    return samples.tobytes()


def tone_payloads(frequency: float, seconds: float, payload_type: int = 0,
                  frame_samples: int = 160) -> list[bytes]:
    return _encode_g711_frames(tone_pcm(frequency, seconds), payload_type,
                               frame_samples)


def dtmf_frames(digits: str, *, payload_type: int = 101,
                duration_ms: int = 160, gap_ms: int = 80
                ) -> list[tuple[bytes, bool]]:
    """Return ``(telephone-event payload, marker)`` frames for DTMF digits."""
    payloads = dtmf_payloads(digits, payload_type=payload_type,
                             duration_ms=duration_ms, gap_ms=gap_ms)
    frames: list[tuple[bytes, bool]] = []
    previous_ended = True
    for payload in payloads:
        ended = bool(payload[1] & 0x80) if len(payload) > 1 else True
        marker = not ended and previous_ended
        frames.append((payload, marker))
        previous_ended = ended
    return frames


def stream_frames(stream: RtpStream) -> list[tuple[int, bytes, bool]]:
    """Replayable ``(payload_type, payload, marker)`` frames from a capture."""
    ordered = sorted(stream.packets, key=lambda packet: packet.sequence)
    return [(packet.payload_type, packet.payload, packet.marker)
            for packet in ordered if packet.payload]


def stream_table_row(index: int, stream: RtpStream) -> list[str]:
    stats = stream.stats()
    return [
        str(index),
        short(stream.src, 18),
        str(stream.src_port),
        short(stream.dst, 18),
        str(stream.dst_port),
        f"0x{stream.ssrc:08x}",
        str(stream.codec or "-"),
        str(stats.get("packets", 0)),
        f"{stats.get('lost_pct', 0)}%" if stats.get("packets") else "-",
        f"{stream.duration:.1f}s",
        str(stream.dialog_id if stream.dialog_id is not None else "-"),
    ]
