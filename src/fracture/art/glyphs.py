from __future__ import annotations

"""Distinct fractured-hacker ASCII art for FRACTURE."""

LOGO_MAIN = r"""
      ▄▀▀▀▀▄     ╱╲     ▄▀▀▀▀▄
     █  ▄▄  █  ╱██╲  █  ▄▄  █
     █ ████ █ ▐████▌ █ ████ █
     █  ▀▀  █  ╲██╱  █  ▀▀  █
      ▀▄▄▄▄▀    ╲╱    ▀▄▄▄▄▀
         F R A C T U R E
          Hassan Azeem
       log blindspot hunter
"""

LOGO_COMPACT = r"root@fracture:~# ./hunt --missing-logs"

ART_HOME = r"""
        .-""-.
       /  ▄▄  \      ┌────────┐
      |  ████  |────►│  SIEM  │
       \  ▀▀  /  ?   └────────┘
        '-..-'   ▲
     attacker ──┘  they see the gap · you don't
"""

ART_PROFILE = r"""
      ┌──── LOG RACK ────┐
      │ ▓ Sysmon  EID 1  │
      │ ░ PS 4104        │
      │ ▓ WinSec 4625    │
      │ ░ DNS audit      │
      └────────┬─────────┘
               └── toggle ingest
"""

ART_SCAN = r"""
         .-======-.
        /  .--.  \     GAP
       |  / @@ \  |    SCAN
       | |  __  | |
        \ \____/ /
         '-====-'
      hunting unlogged paths
"""

ART_REPORT = r"""
     ╔═╦═══════════════╗
    ╔╝ ║  ▄▄▄▄▄▄▄▄▄   ║
    ║  ║  █ REPORT █   ║╲┈┈ torn
    ║  ║  ▀▀▀▀▀▀▀▀▀   ║ ╱┈┈ edge
    ╚══╩═══════╤══════╝
               ▼
          ./artifacts/
"""

ART_WHATIF = r"""
    NOW          PATCH          AFTER
   ┌────┐       ┌────┐         ┌────┐
   │▓░░░│ ───►  │ +  │  ───►   │▓▓▓░│
   │ 34%│       │log │         │ 72%│
   └────┘       └────┘         └────┘
        close one blind path
"""

ART_TEMPLATES = r"""
           ╭──╮
      ╭────┤▓▓├────╮
      │  stack.yaml │
      │ · windows   │
      │ · sysmon    │
      │ · soc       │
       ╰───────────╯
"""

ART_EXPORT = r"""
    .md  .html  .json
     │╲    │    ╱│
     └──╲──┴──╱──┘
          ▼
    ┌─────────────┐
    │ artifacts/  │
    └─────────────┘
"""

ART_SHARE = r"""
    ┌ profile.yaml ─────┐
    │  export  ⇄ import │
    │  share w/ team    │
    └─────────┬─────────┘
              └── diff stacks
"""

ART_ABOUT = r"""
       ╱╲ FRACTURE ╱╲
      ╱  ╲────────╱  ╲
     │  Hassan Azeem   │
     │  hazeem.org     │
      ╲  built to hunt ╱
       ╲ blind logs  ╱
"""

ART_EXIT = r"""
        session ended
           ╲   ╱
            ╲ ╱
         .───▼───.
        '  zZzZz  '
      gaps mapped · stay sharp
"""

ART_CRACK = r"───╱▔▔▔ fracture ▔▔▔╲───"

ART_LOADING = r"""
     ╱╲    ╱╲
    ◉──\\//──◉
     ╲╱    ╲╱
"""

ART_SCENARIOS = r"""
   ┌─ ATT&CK vs LOGS ─────────┐
   │ T1110 spray    [4625]    │
   │ T1059 powershell [4104]  │
   │ T1003 lsass     [EID10]  │
   │ T1071 dns exfil  [dns]   │
   └────────────┬─────────────┘
                └── your stack
"""

GLYPHS: dict[str, str] = {
    "main": LOGO_MAIN,
    "compact": LOGO_COMPACT,
    "home": ART_HOME,
    "profile": ART_PROFILE,
    "scan": ART_SCAN,
    "report": ART_REPORT,
    "whatif": ART_WHATIF,
    "templates": ART_TEMPLATES,
    "export": ART_EXPORT,
    "share": ART_SHARE,
    "about": ART_ABOUT,
    "exit": ART_EXIT,
    "scenarios": ART_SCENARIOS,
    "crack": ART_CRACK,
    "loading": ART_LOADING,
}


def logo_for(screen: str) -> str:
    return GLYPHS.get(screen, LOGO_COMPACT)
