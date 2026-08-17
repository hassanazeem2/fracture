from __future__ import annotations

import json
from html import escape
from pathlib import Path

from .engine import (
    ScanResult,
    SensorProfile,
    replay_all_scenarios,
    sensor_scenario_coverage_matrix,
    severity_counts,
)


def export_markdown(profile: SensorProfile, scan: ScanResult, path: Path) -> Path:
    results = replay_all_scenarios(profile)
    visible = sum(1 for item in results if item.visible)
    lines = [
        "# FRACTURE Report",
        "",
        "**Hassan Azeem**",
        "> If you got hacked tomorrow, would you know what happened?",
        "",
        f"- Profile: `{profile.name}`",
        f"- Coverage: **{scan.coverage_percent}%**",
        f"- Blind spots: **{len(scan.blind_spots)}**",
        f"- Covered checks: **{len(scan.covered)}**",
        f"- Detection coverage: **{visible}/{len(results)}**",
        "",
        "## Gap severity",
        "",
    ]
    for level, count in severity_counts(scan).items():
        lines.append(f"- **{level}:** {count}")
    lines.extend(["", "## Gaps", ""])
    if not scan.blind_spots:
        lines.append("_No blind spots detected in this profile._")
    for spot in scan.blind_spots:
        lines.extend(
            [
                f"### {spot.title}",
                f"- **Severity:** {spot.severity}",
                f"- **Why:** {spot.reason}",
                f"- **Fix:** {spot.fix}",
                "",
            ]
        )
    lines.extend(["## Detection coverage", ""])
    for item in results:
        status = "logged" if item.visible else "gap"
        lines.append(f"- **{item.scenario.title}** — {status} ({item.scenario.log_refs})")
    lines.extend(["", "## Covered", ""])
    for item in scan.covered:
        lines.append(f"- {item}")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def export_json(profile: SensorProfile, scan: ScanResult, path: Path) -> Path:
    results = replay_all_scenarios(profile)
    payload = {
        "profile": profile.__dict__,
        "coverage_percent": scan.coverage_percent,
        "severity_counts": severity_counts(scan),
        "blind_spots": [spot.__dict__ for spot in scan.blind_spots],
        "covered": scan.covered,
        "attack_drills": [
            {
                "id": item.scenario.id,
                "title": item.scenario.title,
                "logged": item.visible,
                "required_logs": item.scenario.log_refs,
                "missing_sensors": item.missing,
            }
            for item in results
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def export_html(profile: SensorProfile, scan: ScanResult, path: Path) -> Path:
    results = replay_all_scenarios(profile)
    matrix = sensor_scenario_coverage_matrix(profile)
    visible = sum(1 for item in results if item.visible)
    counts = severity_counts(scan)
    rows = "".join(
        f"""<tr class="sev-{spot.severity}">
  <td><span class="pill {spot.severity}">{spot.severity}</span></td>
  <td>{spot.title}</td>
  <td>{spot.reason}</td>
  <td>{spot.fix}</td>
</tr>"""
        for spot in scan.blind_spots
    )
    drill_rows = "".join(
        f"""<tr class="{'ok' if item.visible else 'miss'}">
  <td>{'logged' if item.visible else 'gap'}</td>
  <td>{item.scenario.title}</td>
  <td>{item.scenario.log_refs}</td>
</tr>"""
        for item in results
    )
    severity_bars = "".join(
        f"""<div class="sev-row">
  <span class="sev-label">{level}</span>
  <div class="sev-track"><div class="sev-fill {level}" style="width:{(count / max(1, len(scan.blind_spots))) * 100:.0f}%"></div></div>
  <span class="sev-count">{count}</span>
</div>"""
        for level, count in counts.items()
    )
    matrix_headings = "".join(
        f'<th scope="col" title="{escape(scenario.title)}">'
        f'<span>{escape(scenario.title)}</span></th>'
        for scenario in matrix.scenarios
    )
    matrix_rows = "".join(
        f"""<tr>
  <th scope="row"><span class="source-state {'enabled' if row.enabled else 'disabled'}">{'on' if row.enabled else 'off'}</span>{escape(row.sensor_label)}</th>
  {''.join(
      f'<td class="{"covered" if cell.covered else "missing" if cell.required else "not-required"}" '
      f'aria-label="{"covered" if cell.covered else "missing" if cell.required else "not required"}">'
      f'{"✓" if cell.covered else "×" if cell.required else "·"}</td>'
      for cell in row.cells
  )}
</tr>"""
        for row in matrix.rows
    )
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>FRACTURE Report — {profile.name}</title>
  <style>
    :root {{
      --bg: #0b0d10;
      --panel: #12161c;
      --amber: #f5c84c;
      --ice: #7dd3fc;
      --mint: #5de4c7;
      --rose: #fb7185;
      --gold: #fbbf24;
      --ash: #9aa4b2;
      --fog: #2a313c;
      --text: #e8ecf1;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: radial-gradient(circle at top, #151a22 0%, var(--bg) 55%);
      color: var(--text);
      margin: 0;
      padding: 2rem;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 960px; margin: 0 auto; }}
    .logo {{
      color: var(--amber);
      white-space: pre;
      font-size: 11px;
      line-height: 1.2;
      margin-bottom: 1rem;
    }}
    .frame {{
      border: 1px solid var(--fog);
      border-radius: 4px;
      background: linear-gradient(180deg, #141922 0%, var(--panel) 100%);
      padding: 1.25rem 1.5rem;
      box-shadow: 0 0 0 1px #000 inset;
    }}
    h1, h2 {{ color: var(--amber); margin: 0 0 0.75rem; }}
    h2 {{ font-size: 1rem; margin-top: 2rem; }}
    .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; }}
    .card {{
      background: #0d1117;
      border: 1px solid var(--fog);
      border-radius: 4px;
      padding: 1rem;
    }}
    .card strong {{ color: var(--ice); font-size: 1.4rem; display: block; }}
    .meter {{
      height: 14px;
      background: #1a1f27;
      border-radius: 999px;
      overflow: hidden;
      margin-top: 0.5rem;
      border: 1px solid var(--fog);
    }}
    .meter > div {{
      height: 100%;
      background: linear-gradient(90deg, var(--rose), var(--gold), var(--mint));
    }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.92rem; }}
    th, td {{ border: 1px solid var(--fog); padding: 0.65rem 0.75rem; text-align: left; vertical-align: top; }}
    th {{ background: #0d1117; color: var(--ice); }}
    tr.miss td:first-child {{ color: var(--rose); }}
    tr.ok td:first-child {{ color: var(--mint); }}
    .pill {{
      display: inline-block;
      padding: 0.15rem 0.45rem;
      border-radius: 999px;
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .pill.critical {{ background: #3f1d24; color: var(--rose); }}
    .pill.high {{ background: #3a2b12; color: var(--gold); }}
    .pill.medium {{ background: #132433; color: var(--ice); }}
    .sev-row {{ display: grid; grid-template-columns: 72px 1fr 32px; gap: 0.75rem; align-items: center; margin: 0.45rem 0; }}
    .sev-track {{ height: 10px; background: #1a1f27; border-radius: 999px; overflow: hidden; }}
    .sev-fill.critical {{ background: var(--rose); }}
    .sev-fill.high {{ background: var(--gold); }}
    .sev-fill.medium {{ background: var(--ice); }}
    .sev-label, .sev-count {{ color: var(--ash); font-size: 0.85rem; text-transform: capitalize; }}
    .matrix-scroll {{ overflow-x: auto; border: 1px solid var(--fog); margin-top: 0.75rem; }}
    .coverage-matrix {{ width: max-content; min-width: 100%; margin: 0; }}
    .coverage-matrix th:first-child {{
      position: sticky;
      left: 0;
      z-index: 2;
      min-width: 245px;
      background: #0d1117;
    }}
    .coverage-matrix thead th {{ height: 165px; min-width: 54px; padding: 0.45rem; vertical-align: bottom; }}
    .coverage-matrix thead th span {{
      display: inline-block;
      width: 1.2rem;
      white-space: nowrap;
      transform: rotate(-55deg);
      transform-origin: bottom left;
    }}
    .coverage-matrix td {{ min-width: 54px; padding: 0.5rem; text-align: center; font-size: 1.05rem; }}
    .coverage-matrix td.covered {{ color: var(--mint); background: #10231f; }}
    .coverage-matrix td.missing {{ color: var(--rose); background: #2b151b; }}
    .coverage-matrix td.not-required {{ color: #4b5563; }}
    .source-state {{
      display: inline-block;
      width: 2.4rem;
      margin-right: 0.55rem;
      font-size: 0.7rem;
      text-align: center;
      text-transform: uppercase;
    }}
    .source-state.enabled {{ color: var(--mint); }}
    .source-state.disabled {{ color: var(--rose); }}
    .legend {{ color: var(--ash); font-size: 0.82rem; }}
    .legend .covered {{ color: var(--mint); }}
    .legend .missing {{ color: var(--rose); }}
    .footer {{ margin-top: 2rem; color: var(--ash); font-size: 0.85rem; }}
    .crack {{ color: var(--fog); text-align: center; margin: 1rem 0; }}
  </style>
</head>
<body>
  <div class="wrap">
    <pre class="logo">  Hassan Azeem
  ┌──────────────── FRACTURE ────────────────┐
  │  endpoints ──► collectors ──► SIEM hunt  │
  │         log-source gap auditor           │
  └──────────────────────────────────────────┘</pre>
    <div class="frame">
      <h1>FRACTURE Report</h1>
      <p style="color:var(--ash)">Logging ingest audit — read-only profile check</p>
      <div class="meta">
        <div class="card">Stack<strong>{profile.name}</strong></div>
        <div class="card">Log coverage<strong>{scan.coverage_percent}%</strong>
          <div class="meter"><div style="width:{scan.coverage_percent}%"></div></div>
        </div>
        <div class="card">Gaps<strong>{len(scan.blind_spots)}</strong></div>
        <div class="card">Detections<strong>{visible}/{len(results)}</strong></div>
      </div>
      <h2>Gap severity</h2>
      {severity_bars}
      <h2>Log source gaps</h2>
      <table>
        <tr><th>Severity</th><th>Detection</th><th>Issue</th><th>Enable</th></tr>
        {rows or '<tr><td colspan="4">No gaps detected</td></tr>'}
      </table>
      <h2>Detection coverage</h2>
      <table>
        <tr><th>Status</th><th>Pattern</th><th>Required logs</th></tr>
        {drill_rows}
      </table>
      <h2>Sensor × scenario matrix</h2>
      <p class="legend"><span class="covered">✓ enabled</span> · <span class="missing">× required but disabled</span> · · not required</p>
      <div class="matrix-scroll">
        <table class="coverage-matrix">
          <thead><tr><th scope="col">Log source</th>{matrix_headings}</tr></thead>
          <tbody>{matrix_rows}</tbody>
        </table>
      </div>
      <div class="crack">╲──────────── fracture ────────────╱</div>
      <p class="footer">Hassan Azeem · FRACTURE · hazeem.org</p>
    </div>
  </div>
</body>
</html>"""
    path.write_text(html, encoding="utf-8")
    return path
