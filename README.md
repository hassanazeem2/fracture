<div align="center">

```
  ▄▀▀▀▀▄     ╱╲     ▄▀▀▀▀▄
 █  ▄▄  █  ╱██╲  █  ▄▄  █
 █ ████ █ ▐████▌ █ ████ █
 █  ▀▀  █  ╲██╱  █  ▀▀  █
  ▀▄▄▄▄▀    ╲╱    ▀▄▄▄▄▀
     F R A C T U R E
      Hassan Azeem
   log blindspot hunter
```

**find the holes in your logging before someone else does**

<br>

![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue?style=flat-square)
![CI](https://github.com/hassanazeem2/fracture/actions/workflows/ci.yml/badge.svg)
![version](https://img.shields.io/badge/version-1.0.0-amber?style=flat-square)
![license](https://img.shields.io/badge/license-MIT-green?style=flat-square)
![platform](https://img.shields.io/badge/platform-terminal-lightgrey?style=flat-square)

<br>

[run it](#quick-start) · [screenshots](#screenshots) · [menu](#menu) · [roadmap](#roadmap) · [author](#author)

</div>

<br>

> **if something actually happened on our network — would the logs show it?**

that's the question FRACTURE tries to answer. not with agents, not with live attacks — just an honest map of what you're actually ingesting vs what common techniques need.

<br>

---

## about this project

i'm **Hassan Azeem**, college junior studying **cybersecurity** and **cloud security**. i build stuff like this for fun and to see how much i can teach myself outside of lectures.

FRACTURE came from a gap i kept hitting in labs: everyone says *enable Sysmon*, *ship 4625*, *turn on 4104* — but i had no quick way to check whether **my** stack would actually catch cred spray, LSASS dumps, or DNS exfil without spinning up a full purple-team engagement.

⚠️ **work in progress** — i'm updating this repo frequently. v0.4.x works, but screens, checks, and features will keep changing. treat it as a learning project that happens to be useful.

<br>

---

## demo

full walkthrough — boot → menu → profile → gap audit → detection coverage → export

<div align="center">

![FRACTURE terminal demo — full walkthrough] <img width="1876" height="1828" alt="Screen Recording 2026-06-29 at 3 40 55 AM" src="https://github.com/user-attachments/assets/b03f70dd-404b-49dd-90d6-1ca13439ff40" />


*recorded on my machine with `make run`*

</div>

<br>

---

## screenshots

<table>
<tr>
<td width="50%" valign="top">

**quick wins — enable logging**

my favorite screen right now. pick a logging change and see the **coverage delta** before you apply it. the `NOW → PATCH → AFTER` flow makes it easy to explain to someone who doesn't live in Event Viewer.

<br>

<img src="docs/images/screenshot-quick-wins.jpg" alt="Quick wins screen showing coverage delta before applying a logging fix" width="100%">

</td>
<td width="50%" valign="top">

**about**

project context + links. same ascii style as the rest of the app — didn't want a boring wall of text at the end.

<br>

<img src="docs/images/screenshot-about.jpg" alt="About screen" width="100%">

</td>
</tr>
</table>

<br>

---

## what it actually does

```
  you ──► toggle log sources ──► gap audit ──► detection matrix ──► export report
              (profile)            (scan)        (scenarios)         (artifacts)
```

| | |
|---|---|
| **does** | maps your log ingest against gap checks + ATT&CK-style patterns |
| **does not** | connect to hosts, run exploits, or replace a real SIEM audit |
| **output** | `.fracture/profile.json` locally + `artifacts/fracture-report.{md,json,html}` |
| **built for** | students, homelabbers, small teams, anyone prepping for IR |

<br>

---

## quick start

**needs:** Python 3.11+ · terminal with color (iTerm, Terminal.app, Windows Terminal)

```bash
git clone https://github.com/hassanazeem2/fracture.git
cd fracture
make run
```

no make?

```bash
PYTHONPATH=src python3 -m fracture
```

reset profile + exports before a clean demo:

```bash
make reset && make run
```

<br>

---

## menu

| key | screen | what happens |
|:---:|:---|:---|
| `01` | log source inventory | toggle Sysmon, 4625, 4104, DNS, proxy, EDR… saves to `.fracture/` |
| `02` | gap audit | coverage %, severity breakdown, plain-english fixes |
| `03` | report | summary — gaps, coverage, detection score |
| `04` | quick wins | preview + apply a logging fix in one shot |
| `05` | stack presets | load yaml templates (`windows-default`, `soc-starter`, etc.) |
| `06` | export | write reports to `artifacts/` |
| `07` | about | project info |
| `08` | detection coverage | T1110, T1059, T1003… mapped to your sources — `[ok]` or `[gap]` |
| `09` | share profile | export/import/diff yaml + import Sysmon/audit configs |
| `00` | exit | save + quit |

<br>

<details>
<summary><b>log sources checked</b> (click to expand)</summary>

<br>

| source | why it matters |
|:---|:---|
| Sysmon | endpoint telemetry — process, network, registry |
| PowerShell logs | script block logging (4104) |
| Failed logins | brute force / spray (4625) |
| DNS queries | exfil + C2 over DNS |
| Proxy logs | URL visibility, malware downloads |
| Process command-line | 4688 with cmdline |
| LSASS monitoring | cred dump attempts (Sysmon EID 10) |
| Registry auditing | Run key persistence |
| Scheduled task logs | task creation (4698) |
| VPN auth logs | remote access trail |
| EDR alerts | endpoint alerts into SIEM |
| CloudTrail | AWS API activity — keys, IAM, resource changes |
| Entra sign-ins | Azure AD auth trail |
| VPC flow logs | cloud network visibility |
| GuardDuty | AWS threat findings into SIEM |

</details>

<details>
<summary><b>stack presets</b> (under <code>templates/</code>)</summary>

<br>

| preset | vibe |
|:---|:---|
| `windows-default` | stock logging only. depressing but realistic. |
| `sysmon-basic` | homelab starter — Sysmon + cmdline + registry |
| `soc-starter` | lean SOC target stack |
| `hospital` | everything on — high-sensitivity thought experiment |
| `minimal-budget` | cheap wins when you have no budget |
| `cloud-hybrid` | endpoint + AWS/Azure logging starter |

load from menu `05`, tweak in `01`.

</details>

<br>

---

## project layout

```
fracture/
├── .github/workflows/  # CI — tests + CLI smoke on push
├── src/fracture/       # tui, engine, ascii art, exporters, importers
├── templates/          # yaml stack presets
├── examples/           # sample Sysmon xml + ingest audit yaml
├── tests/              # engine + importer tests
├── docs/images/        # readme media
├── Makefile            # run · test · reset
└── pyproject.toml
```

```bash
make test    # run unit tests
```

GitHub Actions runs the same suite on every push to `main` (Python 3.11–3.13).

CI check (no TUI):

```bash
PYTHONPATH=src python3 -m fracture check --template soc-starter --quiet
PYTHONPATH=src python3 -m fracture check --profile shared/fracture-profile.yaml --min-coverage 70 --json --quiet
```

Import a real config into a shareable profile:

```bash
PYTHONPATH=src python3 -m fracture import examples/sysmon-minimal.xml --apply
PYTHONPATH=src python3 -m fracture import examples/ingest-audit.example.yaml --merge shared/fracture-profile.yaml
PYTHONPATH=src python3 -m fracture diff .fracture/profile.json shared/fracture-profile.yaml
PYTHONPATH=src python3 -m fracture export --out artifacts
```

<br>

---

## roadmap

stuff i want to add as i keep learning:

- [x] parse Sysmon XML and ingest-audit YAML (GPO/Azure exports next)
- [x] cloud log sources — CloudTrail, Entra sign-ins, VPC flow, GuardDuty
- [x] diff two profiles side-by-side
- [x] shareable profile import/export for teams
- [x] better HTML report
- [x] CI mode — `fracture check --profile` / `--template`
- [x] GitHub Actions — automated tests on every push

future ideas: GPO / Azure export parsers, pip publish, broader importer coverage.

ideas welcome → [open an issue](https://github.com/hassanazeem2/fracture/issues)

<br>

---

## author

<div align="center">

**Hassan Azeem**

cybersecurity + cloud security student · building tools to learn

<br>

[![site](https://img.shields.io/badge/hazeem.org-000?style=flat-square&logo=firefoxbrowser&logoColor=white)](https://hazeem.org)
[![github](https://img.shields.io/badge/@hassanazeem2-000?style=flat-square&logo=github&logoColor=white)](https://github.com/hassanazeem2)

</div>

<br>

---

<div align="center">

MIT · do whatever, attribution appreciated

**FRACTURE** · log blindspot hunter

</div>
