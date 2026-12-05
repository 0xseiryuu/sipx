"""Educational packet-construction reports.

Every crafted action can produce a :class:`BuildReport` describing which
values came from the sniffed dialog, which were generated, and what was
injected or changed.  The reports are intentionally in English.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import ui


@dataclass
class BuildRow:
    field: str
    source: str
    value: str
    change: str = ""          # added / changed / reused / generated / captured
    old: str | None = None     # previous value for changed rows


@dataclass
class BuildReport:
    action: str
    summary: str
    input: str
    rows: list[BuildRow] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    extra_lines: list[str] = field(default_factory=list)
    request: str | None = None
    request_title: str = ""
    header_flags: dict[str, str] = field(default_factory=dict)


def render_report(report: BuildReport) -> str:
    lines = [
        ui.section(f"Build report - {report.action}"),
        f"  {ui.C.bold('What:')}  {report.summary}",
        f"  {ui.C.bold('Input:')} {report.input}",
    ]
    if report.rows:
        lines.append(ui.table(
            ["field", "origin", "value"],
            [[row.field, row.source, row.value] for row in report.rows],
            max_widths=[27, 34, 76],
        ))
    changes = [row for row in report.rows
               if row.change in ("added", "changed", "reused")]
    if changes:
        lines.append(ui.C.bold(ui.C.cyan("  Injected / changed fields:")))
        for row in changes:
            if row.change == "added":
                lines.append(f"    {ui.C.green('+ ' + row.field)}: "
                             f"{ui.C.green(row.value)}")
            elif row.change == "changed":
                old = row.old if row.old is not None else "-"
                lines.append(f"    {ui.C.yellow('~ ' + row.field)}: "
                             f"{ui.C.red(old)} -> {ui.C.green(row.value)}")
            else:
                lines.append(f"    {ui.C.grey('= ' + row.field)}: "
                             f"{ui.C.yellow(row.value)} "
                             f"{ui.C.grey('(reused from capture)')}")
    for line in report.extra_lines:
        lines.append("  " + line)
    if report.notes:
        lines.append(ui.C.bold(ui.C.cyan("  Notes:")))
        for note in report.notes:
            lines.append("    " + ui.C.grey("- " + note))
    if report.request:
        lines.append("")
        lines.append(ui.message_preview(
            report.request,
            title=report.request_title or f"{report.action} request",
            header_flags=report.header_flags,
        ))
    lines.append(ui.C.grey(
        "  Legend: + added by SIPX   ~ changed by SIPX   "
        "= reused from capture   (other values are generated/captured)"))
    return "\n".join(lines)