from __future__ import annotations

import sys
import time
from collections.abc import Callable
from typing import TypeVar

from .art.glyphs import GLYPHS
from .style import AMBER, ASH, GOLD, ICE, MINT, ROSE, c, clear, print_ascii

T = TypeVar("T")

CHECK_FRAMES = [
    r"  [ ] failed logins (4625)",
    r"  [ ] powershell (4104)",
    r"  [ ] lsass access (E10)",
    r"  [ ] dns audit",
    r"  [ ] proxy url logs",
    r"  [ ] sysmon ingest",
]

EXPORT_FRAMES = [
    r"   writing markdown ...",
    r"   writing json ......",
    r"   writing html ......",
    r"   [##########........]",
    r"   [################..]",
    r"   [####################]",
]

SPINNER = ["◐", "◓", "◑", "◒"]


def _tty() -> bool:
    return sys.stdout.isatty()


def _write_line(text: str) -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _replace_block(lines: list[str], offset: int = 0) -> None:
    if offset:
        sys.stdout.write(f"\033[{offset}F")
    for line in lines:
        sys.stdout.write("\033[2K" + line + "\n")
    sys.stdout.flush()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def play_frames(
    frames: list[str],
    *,
    label: str,
    color: str = ICE,
    frame_delay: float = 0.07,
    art_color: str | None = None,
) -> None:
    if not _tty():
        _write_line(c(f"  {label} ... done", ASH))
        return

    art_color = art_color or color
    _write_line(c(f"  {label}", color))
    for frame in frames:
        _replace_block([c(f"  {frame}", art_color)], offset=1)
        _sleep(frame_delay)
    _replace_block([c("  done", MINT)], offset=1)


def boot_sequence() -> None:
    if not _tty():
        return

    clear()
    print_ascii(GLYPHS["loading"], tone=ICE)
    for label in ("load exploits.db", "read stacks", "ready"):
        for index, glyph in enumerate(SPINNER * 2):
            sys.stdout.write("\r\033[2K" + c(f"  {glyph} {label}", GOLD))
            sys.stdout.flush()
            _sleep(0.05)
        sys.stdout.write("\r\033[2K" + c(f"  done · {label}", MINT) + "\n")
        sys.stdout.flush()
    _sleep(0.15)
    clear()


def scan_sequence(on_tick: Callable[[int, int], None] | None = None) -> None:
    checks = [
        "profile ingest map",
        "event source checklist",
        "gap severity rollup",
    ]
    if not _tty():
        if on_tick:
            for index in range(len(checks)):
                on_tick(index + 1, len(checks))
        return

    _write_line(c("  running gap_scan", ROSE))
    total = len(checks)
    for index, label in enumerate(checks, 1):
        frame = CHECK_FRAMES[(index - 1) % len(CHECK_FRAMES)]
        if on_tick:
            on_tick(index, total)
        _replace_block(
            [
                c(f"  [{index}/{total}] {label}", GOLD),
                c(f"  {frame}", ICE),
            ],
            offset=2,
        )
        _sleep(0.1)
        _write_line(c(f"  done · {label}", MINT))


def export_sequence(path: str) -> None:
    if not _tty():
        return

    _write_line(c("  writing report artifacts", AMBER))
    for frame in EXPORT_FRAMES:
        _replace_block(
            [
                c("  writing report artifacts", AMBER),
                c(f"  {frame}", GOLD),
                c(f"  → {path}", ASH),
            ],
            offset=3,
        )
        _sleep(0.07)
    _write_line("")


def template_load_sequence(name: str) -> None:
    label = f"apply stack preset: {name}"
    if not _tty():
        _write_line(c(f"  done · {label}", MINT))
        return

    frames = [
        f"  open templates/{name}.yaml",
        "  map sensors → profile",
        "  save .fracture/profile.json",
        "  ready",
    ]
    play_frames(frames, label=label, color=GOLD, frame_delay=0.1, art_color=ICE)


def profile_sync_sequence() -> None:
    play_frames(
        [
            "write .fracture/profile.json",
            "refresh coverage score",
            "update gap checklist",
        ],
        label="save log-source profile",
        color=ICE,
        frame_delay=0.08,
    )


def whatif_sequence() -> None:
    play_frames(
        [
            "diff current profile",
            "score each logging fix",
            "rank by coverage delta",
        ],
        label="calculate config diffs",
        color=GOLD,
        frame_delay=0.09,
        art_color=ICE,
    )


def scenario_sequence() -> None:
    play_frames(
        [
            "load detection matrix",
            "match required log sources",
            "mark gaps per technique",
        ],
        label="check detection coverage",
        color=ROSE,
        frame_delay=0.09,
        art_color=ICE,
    )


def apply_fix_sequence(label: str) -> None:
    play_frames(
        [
            f"enable: {label}",
            "update profile.json",
            "rescan log sources",
        ],
        label="apply logging change",
        color=MINT,
        frame_delay=0.09,
        art_color=ICE,
    )
