"""Terminal UI helpers: colours, tables, previews and result rendering."""

from __future__ import annotations

import getpass
import os
import shutil
import sys
import textwrap
from typing import Iterable, Sequence


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


_enable_windows_ansi()


def _safe_console() -> None:
    """Never crash on characters the active code page cannot encode."""
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass


_safe_console()


def _console_encoding() -> str:
    try:
        return (sys.stdout.encoding or "ascii").lower()
    except Exception:
        return "ascii"


def _encodable(text: str) -> bool:
    try:
        text.encode(_console_encoding(), "strict")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


# Windows consoles often run cp1250/cp437, which has no box-drawing glyphs.
UNICODE_UI = _encodable("─│┌└▌→")
BAR = "─" if UNICODE_UI else "-"
VLINE = "│" if UNICODE_UI else "|"
CORNER_TL = "┌" if UNICODE_UI else "+"
CORNER_BL = "└" if UNICODE_UI else "+"
BLOCK = "▌" if UNICODE_UI else ">"
ARROW = "→" if UNICODE_UI else "->"
DOT = "·" if _encodable("·") else "-"
ELLIPSIS = "…" if _encodable("…") else "..."


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    GREY = "\033[90m"
    BG_RED = "\033[41m"

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled and os.environ.get("NO_COLOR", "") == "" and sys.stdout.isatty()

    def __call__(self, text: object, *styles: str) -> str:
        if not self.enabled:
            return str(text)
        return "".join(styles) + str(text) + self.RESET

    def bold(self, text: object) -> str:
        return self(text, self.BOLD)

    def dim(self, text: object) -> str:
        return self(text, self.DIM)

    def red(self, text: object) -> str:
        return self(text, self.RED)

    def green(self, text: object) -> str:
        return self(text, self.GREEN)

    def yellow(self, text: object) -> str:
        return self(text, self.YELLOW)

    def cyan(self, text: object) -> str:
        return self(text, self.CYAN)

    def magenta(self, text: object) -> str:
        return self(text, self.MAGENTA)

    def grey(self, text: object) -> str:
        return self(text, self.GREY)


C = Color(True)


BANNER = r"""
   _____ _____ _____  __   __
  / ____|_   _|  __ \ \ \ / /
 | (___   | | | |__) | \ V /
  \___ \  | | |  ___/   > <
  ____) |_| |_| |      / . \
 |_____/|_____|_|     /_/ \_\
"""


def banner(version: str = "1.0.0", *, lab_host: str | None = None,
           lab_port: int | None = None, domain: str | None = None) -> str:
    line = C.cyan(BANNER.rstrip("\n"))
    subtitle = C.bold(f"SIPX {version}") + C.grey(
        "  -  SIP/RTP capture, analysis & packet crafting console")
    if lab_host:
        target = f"{lab_host}:{lab_port or 5060}"
        if domain:
            target += f" ({domain})"
        lab_line = C.yellow(f"  Current target: {target}. "
                            f"Authorized lab use only.")
    else:
        lab_line = C.yellow("  No target configured. Use --lab-host or sipx.json. "
                            "Authorized lab use only.")
    details = [
        C.grey("  Capture: pcap / Npcap / remote tcpdump   |   "
               "Analyze: dialogs, identities, RTP/WAV"),
        C.grey("  Craft: OPTIONS/INVITE/BYE/CANCEL/MESSAGE/REFER   |   "
               "Inject: RTP (WAV/tone/DTMF/replay)"),
        lab_line,
        C.grey("  Type 'help' for commands, 'menu' for the menu. "
               "Build reports: 'explain off' to disable."),
    ]
    return f"{line}\n  {subtitle}\n" + "\n".join(details) + "\n"


def term_width(default: int = 110) -> int:
    return max(60, min(shutil.get_terminal_size((default, 24)).columns, 160))


def truncate(value: object, width: int) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    if len(text) <= width:
        return text
    return text[: max(1, width - len(ELLIPSIS))] + ELLIPSIS


def table(headers: Sequence[str], rows: Iterable[Sequence[object]], *,
          max_widths: Sequence[int] | None = None,
          align: Sequence[str] | None = None) -> str:
    rows = [list(map(lambda x: "" if x is None else str(x), row)) for row in rows]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row[: len(widths)]):
            widths[i] = max(widths[i], len(cell))
    if max_widths:
        widths = [min(w, max_widths[i] if i < len(max_widths) else w)
                  for i, w in enumerate(widths)]
    # Wrap/truncate cells.
    def fit(value: str, width: int) -> str:
        value = truncate(value, width)
        return value.ljust(width)

    out = []
    out.append("  ".join(C.bold(fit(h, widths[i])) for i, h in enumerate(headers)))
    out.append(C.grey("  ".join(BAR * w for w in widths)))
    for row in rows:
        cells = []
        for i, width in enumerate(widths):
            value = row[i] if i < len(row) else ""
            if align and i < len(align) and align[i] == "r":
                cells.append(value.rjust(width))
            else:
                cells.append(fit(value, width))
        out.append("  ".join(cells))
    return "\n".join(out)


def print_table(headers: Sequence[str], rows: Iterable[Sequence[object]], **kwargs) -> None:
    print(table(headers, rows, **kwargs))


def kv(key: str, value: object, *, width: int = 18) -> str:
    return f"  {C.grey(key.ljust(width))} {value}"


def section(title: str) -> str:
    return f"\n{C.bold(C.cyan(BLOCK + ' ' + title))}"


def hr(char: str = BAR) -> str:
    return C.grey(char * min(term_width(), 100))


def status_line(text: str) -> str:
    return C.grey(DOT + " " + text)


def clear_screen() -> None:
    if not sys.stdout.isatty():
        return
    print("\033[2J\033[H", end="", flush=True)


def message_preview(text: str, *, max_body_lines: int = 40, title: str = "SIP message",
                    header_flags: dict[str, str] | None = None) -> str:
    lines = text.replace("\r\n", "\n").splitlines()
    if not lines:
        return ""
    flags = {name.lower(): flag for name, flag in (header_flags or {}).items()}
    out = [C.bold(C.cyan(f"{CORNER_TL}{BAR} {title} " + BAR * 4))]
    body_start = None
    for line in lines[: max_body_lines + 2]:
        if line == "":
            body_start = True
            out.append(C.grey(VLINE))
            continue
        if body_start:
            out.append(C.grey(VLINE + " ") + C.yellow(line))
        else:
            if ":" in line:
                name, value = line.split(":", 1)
                flag = flags.get(name.strip().lower())
                if flag == "added":
                    prefix, name_color = C.green("+ "), C.green
                elif flag == "changed":
                    prefix, name_color = C.yellow("~ "), C.yellow
                elif flag == "reused":
                    prefix, name_color = C.grey("= "), C.grey
                else:
                    prefix, name_color = "", C.cyan
                out.append(C.grey(VLINE + " ") + prefix
                           + name_color(name + ":") + value)
            else:
                out.append(C.grey(VLINE + " ") + C.bold(line))
    if len(lines) > max_body_lines + 2:
        out.append(C.grey(f"{VLINE} {ELLIPSIS} {len(lines) - max_body_lines - 2} more lines"))
    out.append(C.cyan(CORNER_BL + BAR * (term_width() - 20)))
    return "\n".join(out)


def print_result(result, *, show_request: bool = True, show_responses: bool = True,
                 header_flags: dict[str, str] | None = None) -> None:
    """Pretty-print a SendResult/CallResult without importing actions."""
    if show_request:
        print(message_preview(result.request, title=f"{result.method} request",
                              header_flags=header_flags))
    if show_responses and result.responses:
        print(section("Responses"))
        for msg in result.responses:
            if not msg.is_response:
                print(C.yellow(f"  <- {msg.summary()} (request)"))
                continue
            code = msg.status_code or 0
            color = C.green if code < 300 else (C.yellow if code < 400 else C.red)
            line = f"  <- {msg.summary()}"
            print(color(line))
            if msg.cseq:
                print(C.grey(f"       CSeq: {msg.cseq}"))
            for name in ("WWW-Authenticate", "Proxy-Authenticate", "Reason", "Server"):
                value = msg.get(name)
                if value:
                    print(C.grey(f"       {name}: {value}"))
    final = getattr(result, "final", None)
    if getattr(result, "method", "") == "CANCEL":
        for msg in getattr(result, "responses", []):
            if (msg.is_response and msg.cseq_method == "CANCEL"
                    and (msg.status_code or 0) >= 200):
                final = msg
    if final is not None:
        color = C.green if (final.status_code or 0) < 300 else C.red
        summary = final.summary()
        if getattr(result, "method", "") == "CANCEL":
            summary = "CANCEL " + summary
        print(f"\n  {C.bold('Result:')} {color(summary)}")
    elif getattr(result, "ok", False) and getattr(result, "note", "") == "dry-run":
        print(f"\n  {C.bold('Result:')} {C.green('request built (dry-run; not sent)')}")
    elif getattr(result, "ok", False):
        print(f"\n  {C.bold('Result:')} {C.green('ok (no final response recorded)')}")
    else:
        print(f"\n  {C.bold('Result:')} {C.red('no final response / timeout')}")
    if getattr(result, "authenticated", False):
        print(C.grey("  Digest: authenticated request sent"))
    challenge = getattr(result, "challenge", None)
    if challenge:
        print(C.grey(f"  Challenge: {challenge.summary()}"))
    note = getattr(result, "note", "")
    if note:
        print(C.grey(f"  Note: {note}"))
    extra = getattr(result, "extra", {}) or {}
    for key in ("target", "ruri", "cseq", "contact", "expires", "branch"):
        if key in extra:
            print(C.grey(f"  {key}: {extra[key]}"))
    if hasattr(result, "rtp_sent") and (result.rtp_sent or result.rtp_received):
        print(C.grey(f"  RTP sent: {result.rtp_sent}  received: {result.rtp_received}"))
    if getattr(result, "remote_media", ""):
        print(C.grey(f"  Media: {result.remote_media}"))
    if extra.get("recorded_wav"):
        seconds = extra.get("recorded_seconds")
        duration = f" ({seconds:g}s)" if isinstance(seconds, (int, float)) else ""
        print(C.green(f"  Received audio WAV: {extra['recorded_wav']}{duration}"))
    elif extra.get("record_error"):
        print(C.yellow(f"  Recording: {extra['record_error']}"))


def _windows_masked_password(prompt: str) -> str:
    import msvcrt

    print(prompt, end="", flush=True)
    chars: list[str] = []
    while True:
        char = msvcrt.getwch()
        if char in ("\r", "\n"):
            print()
            return "".join(chars)
        if char == "\x03":
            print()
            raise KeyboardInterrupt
        if char == "\x1a":
            print()
            raise EOFError
        if char in ("\b", "\x7f"):
            if chars:
                chars.pop()
                print("\b \b", end="", flush=True)
            continue
        if char in ("\x00", "\xe0"):
            msvcrt.getwch()  # Ignore the second code of a special key.
            continue
        if char.isprintable():
            chars.append(char)
            print("*", end="", flush=True)


def ask_password(prompt: str) -> str:
    styled_prompt = C.bold(prompt)
    if sys.version_info >= (3, 14):
        return getpass.getpass(styled_prompt, echo_char="*")
    if os.name == "nt" and sys.stdin.isatty():
        return _windows_masked_password(styled_prompt)
    return getpass.getpass(styled_prompt)


def ask(prompt: str, default: str | None = None, *, allow_empty: bool = False) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(C.bold(prompt) + suffix + ": ").strip()
        if value:
            return value
        if default is not None:
            return default
        if allow_empty:
            return ""
        print(C.yellow("  Enter a value."))


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    suffix = " [Y/n]" if default else " [y/N]"
    value = input(C.bold(prompt) + suffix + ": ").strip().lower()
    if not value:
        return default
    return value in ("y", "yes", "a", "ano", "áno")


def choose(prompt: str, options: Sequence[tuple[str, str]], default: int = 1) -> str:
    print(C.bold(prompt))
    for i, (key, label) in enumerate(options, 1):
        marker = C.green("›") if i == default else " "
        print(f"  {marker} {C.cyan(str(i))}. {label}  {C.grey('(' + key + ')')}")
    while True:
        value = input(C.bold(f"Choice [{default}]: ")).strip()
        if not value:
            return options[default - 1][0]
        if value.isdigit() and 1 <= int(value) <= len(options):
            return options[int(value) - 1][0]
        for key, _label in options:
            if value.lower() == key.lower():
                return key
        print(C.yellow("  Invalid choice."))


def print_json_block(data: object) -> None:
    import json
    print(json.dumps(data, ensure_ascii=False, indent=2))


def wrap(text: str, width: int | None = None) -> str:
    return textwrap.fill(text, width=width or term_width())
