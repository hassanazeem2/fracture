from __future__ import annotations

import os
import sys
import textwrap

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

# Cohesive palette — amber structure, ice art, mint ok, rose gap, ash muted
AMBER = "\033[38;5;214m"
GOLD = "\033[38;5;220m"
ICE = "\033[38;5;81m"
MINT = "\033[38;5;121m"
ROSE = "\033[38;5;203m"
ASH = "\033[38;5;245m"
FOG = "\033[38;5;240m"
WHITE = "\033[38;5;255m"


def c(text: str, color: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{color}{text}{RESET}"


def clear() -> None:
    os.system("clear" if os.name != "nt" else "cls")


def pause() -> None:
    input(c("  press enter ──", ASH))


def print_ascii(art: str, *, tone: str = ICE) -> None:
    """Print a block of ASCII art in one consistent accent color."""
    for line in art.strip("\n").splitlines():
        stripped = line.rstrip()
        if stripped:
            print(c(stripped, tone))


def coverage_meter(value: int, width: int = 24) -> str:
    filled = max(0, min(width, round((value / 100) * width)))
    bar = c("▓" * filled, GOLD) + c("░" * (width - filled), FOG)
    return bar


def draw_divider(width: int = 72, label: str = "fracture") -> str:
    pad = max(0, width - len(label) - 4)
    left = pad // 2
    right = pad - left
    return c("─" * left, FOG) + c(f" {label} ", GOLD) + c("─" * right, FOG)


def draw_status_strip(coverage: int, active: int, total: int) -> list[str]:
    if coverage < 40:
        pct_color = ROSE
    elif coverage < 70:
        pct_color = GOLD
    else:
        pct_color = MINT
    return [
        f"  {c('coverage', ASH)} {c(f'{coverage:>3}%', pct_color)} {coverage_meter(coverage, 16)}"
        f"  {c('sources', ASH)} {c(f'{active}/{total}', MINT if active >= total // 2 else GOLD)}",
    ]


def draw_fracture_frame(
    title: str,
    body_lines: list[str],
    footer: str | None = None,
    *,
    art: str | None = None,
    width: int = 76,
) -> str:
    inner = width - 4
    top = c("▛" + "▀" * (width - 2) + "▜", AMBER)
    bottom = c("▙" + "▄" * (width - 2) + "▟", AMBER)
    lines: list[str] = [top]

    title_line = f"▌ {title}"
    lines.append(c(title_line.ljust(width - 1), BOLD + WHITE) + c("▐", AMBER))

    if art:
        for raw in art.strip("\n").splitlines():
            chunk = raw.rstrip()
            if not chunk:
                continue
            padded = f"  {chunk}"[:inner].ljust(inner)
            lines.append(c("▌ ", FOG) + c(padded, ICE) + c(" ▐", FOG))

    for body in body_lines:
        for segment in str(body).splitlines() or [""]:
            if not segment.strip():
                continue
            for chunk in textwrap.wrap(segment, width=inner) or [""]:
                lines.append(c("▌ ", FOG) + chunk.ljust(inner) + c(" ▐", WHITE))

    if footer:
        for chunk in textwrap.wrap(footer, width=inner) or [""]:
            lines.append(c("▌ ", FOG) + c(chunk.ljust(inner), ASH) + c(" ▐", FOG))

    lines.append(bottom)
    return "\n".join(lines)


def draw_option_rail(options: list[tuple[str, str, str]], inner: int = 72) -> list[str]:
    rows: list[str] = []
    for code, label, hint in options:
        plain = f"{code}  ▸ {label}"
        pad = max(1, inner - len(plain) - len(hint))
        rows.append(f"{c(code, GOLD)}  ▸ {label}{' ' * pad}{c(hint, ASH)}")
    return rows


SEVERITY_COLORS = {
    "critical": ROSE,
    "high": GOLD,
    "medium": ICE,
}


def draw_severity_map(counts: dict[str, int], width: int = 20) -> list[str]:
    rows: list[str] = [c("  gap severity", ASH)]
    total = max(1, sum(counts.values()))
    for level in ("critical", "high", "medium"):
        count = counts.get(level, 0)
        filled = round((count / total) * width) if count else 0
        bar = c("█" * filled, SEVERITY_COLORS[level]) + c("░" * (width - filled), FOG)
        rows.append(f"  {level:<9} {bar} {c(str(count).rjust(2), SEVERITY_COLORS[level])}")
    return rows


def draw_log_verdict(logged: bool, title: str) -> str:
    if logged:
        return c(f"  [ok]   {title}", MINT)
    return c(f"  [gap]  {title}", ROSE)


draw_crack_line = draw_divider
draw_radar = draw_status_strip
draw_scenario_verdict = draw_log_verdict

# Legacy helper — now prints single-tone art
def colorize_lines(text: str, palette: list[str] | None = None) -> str:
    tone = (palette or [ICE])[0]
    return "\n".join(c(line, tone) for line in text.strip("\n").splitlines())
