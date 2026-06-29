# FRACTURE

**log blindspot hunter** — a terminal tool I built to answer one question I kept running into in class and labs:

> if something actually happened on our network, would the logs show it?

I'm Hassan Azeem — college junior studying cybersecurity and cloud security. I make projects like this for fun and to see how much I can teach myself. FRACTURE started because I was tired of reading about "enable Sysmon" and "ship 4625 to your SIEM" in theory without a simple way to sanity-check whether my *profile* of logging would actually catch real attack patterns.

**This repo is actively being built.** v0.3.x is usable, but I'm updating it frequently. Things will change, screens will get reworked, and there's a lot I still want to add (real config parsers, cloud log sources, etc.). Treat it as a learning project that happens to be useful — not a finished product.

---

## Demo

Full walkthrough — boot, menu, profile, gap audit, detection coverage, export:

![FRACTURE terminal demo — full walkthrough] <img width="1876" height="1828" alt="Screen Recording 2026-06-29 at 3 40 55 AM" src="https://github.com/user-attachments/assets/b03f70dd-404b-49dd-90d6-1ca13439ff40" />


*Recorded from my machine running `make run`. Shows the ASCII UI, menu flow, and how coverage changes as you work through the tool.*

---

## Screenshots

### Home — logging gap auditor

The main menu. Coverage meter on the left, numbered routes on the right. The little ASCII diagram is the whole point of the project: attacker path → gap → SIEM. If you're at 0% coverage, you're living in the `?`.

*(See the demo image above for the home screen in motion.)*

### Quick wins — enable logging

This is probably my favorite screen right now. You pick a logging change (PowerShell, Sysmon + LSASS, DNS, registry/tasks) and it shows you the **coverage delta** before you commit to it. The `NOW → PATCH → AFTER` art is cheesy but it clicks when you're explaining this to someone non-technical.

![Quick wins screen — coverage delta before applying a logging fix](docs/images/screenshot-quick-wins.jpg)

### About

Project context, links, and the usual "no agents, no live scans" disclaimer. I wanted the about screen to feel like the rest of the app instead of a boring text dump.

![About screen](docs/images/screenshot-about.jpg)

---

## What it does (plain English)

FRACTURE does **not** attack anything and does **not** connect to your network. It's a local checklist:

1. You tell it what log sources you actually ingest (Sysmon, Windows Security 4625, PowerShell 4104, DNS, proxy, EDR, etc.)
2. It runs those against a set of **gap checks** — things you'd want to see if creds got sprayed, someone ran encoded PowerShell, LSASS got touched, etc.
3. It maps common techniques (T1110, T1059, T1003, T1071…) to the log sources they need
4. It exports markdown / JSON / HTML you can hand to a lead or keep for yourself before an incident

Think of it as a **pre-IR sanity check** for students, homelabbers, and small teams who don't have time for a full purple-team engagement but still need to know where they're blind.

---

## Run it

Requirements: **Python 3.11+**, terminal with color support (iTerm, Terminal.app, Windows Terminal, etc.)

```bash
git clone https://github.com/hassanazeem2/fracture.git
cd fracture
make run
```

Or without make:

```bash
PYTHONPATH=src python3 -m fracture
```

CLI subcommands:

```bash
PYTHONPATH=src python3 -m fracture tui    # interactive UI (default)
PYTHONPATH=src python3 -m fracture check  # quick default-stack audit
```

---

## Menu walkthrough

| Key | Screen | What it does |
|-----|--------|--------------|
| `01` | **Log source inventory** | Toggle what's on in your environment. Saves to `.fracture/profile.json` |
| `02` | **Gap audit** | Scores your profile, lists gaps with severity + how to enable the missing source |
| `03` | **Report** | Summary view — coverage, gap count, detection coverage score |
| `04` | **Quick wins** | See coverage % if you enable one fix; apply it and save |
| `05` | **Stack presets** | Load yaml templates (`windows-default`, `sysmon-basic`, `soc-starter`, `hospital`, `minimal-budget`) |
| `06` | **Export** | Writes `artifacts/fracture-report.{md,json,html}` |
| `07` | **About** | Project info |
| `08` | **Detection coverage** | ATT&CK-style patterns vs your log sources — `[ok]` or `[gap]` per technique |
| `00` | **Exit** | Saves and quits |

---

## Log sources it checks

These are the toggles in the profile screen. Names are simplified; the audit maps them to real event types:

| Source | What it's for |
|--------|----------------|
| Sysmon | Rich endpoint telemetry (process, network, registry) |
| PowerShell logs | Script block logging (4104) |
| Failed logins | Brute force / spray (4625) |
| DNS queries | Exfil, C2 over DNS |
| Proxy logs | Web downloads, URL visibility |
| Process command-line | 4688 with command line |
| LSASS monitoring | Credential dump attempts (Sysmon EID 10) |
| Registry auditing | Persistence via Run keys |
| Scheduled task logs | Task creation (4698) |
| VPN auth logs | Remote access visibility |
| EDR alerts | Endpoint alert stream into SIEM |

---

## Stack presets

Under `templates/` — yaml files you can edit or extend:

- **windows-default** — stock Windows, basically failed logins only. Depressing but realistic.
- **sysmon-basic** — Sysmon + cmdline + registry. Common homelab starter.
- **soc-starter** — what a lean SOC might aim for without going full enterprise
- **hospital** — everything on (high-sensitivity thought experiment)
- **minimal-budget** — cheap wins if you have almost no budget

Load one from menu `05`, then tweak in `01`.

---

## Reset for a clean run

Profile and exports are local:

```bash
rm -rf .fracture artifacts
make run
```

---

## Project layout

```
fracture/
├── src/fracture/       # app code (tui, engine, ascii art, exporters)
├── templates/          # yaml stack presets
├── tests/              # engine unit tests
├── docs/images/        # readme screenshots
├── Makefile            # make run / make test
└── pyproject.toml
```

---

## Tests

```bash
make test
```

---

## Roadmap (stuff I want to add)

- [ ] Parse real Sysmon / GPO / Azure export instead of manual toggles
- [ ] Cloud log sources (CloudTrail, Entra sign-ins, etc.) — I'm in cloud security classes and want this here
- [ ] Diff two profiles side-by-side
- [ ] Import/export profile from a shareable file for team use
- [ ] Better HTML report theming
- [ ] Maybe a non-interactive CI mode for checking a committed yaml profile

If you have ideas, open an issue. I'm learning as I go.

---

## Author

**Hassan Azeem** — cybersecurity + cloud security student, building tools to learn.

- [hazeem.org](https://hazeem.org)
- [github.com/hassanazeem2](https://github.com/hassanazeem2)

---

## License

MIT — do whatever, attribution appreciated.
