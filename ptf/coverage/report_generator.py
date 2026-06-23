from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ptf.core.models import CoverageReport, TechniqueResult

from .calculator import TECHNIQUE_PRIORITY


def _bar(pct: float, width: int = 20) -> str:
    filled = round(pct / 100 * width)
    return "█" * filled + "░" * (width - filled)


def _severity_badge(pct: float) -> str:
    if pct >= 80:
        return "🟢 GOOD"
    elif pct >= 50:
        return "🟡 MODERATE"
    else:
        return "🔴 CRITICAL"


class ReportGenerator:
    def generate_html(self, report: CoverageReport, output_path: str) -> None:
        ops = report.operation_results
        all_results: list[TechniqueResult] = []
        for op in ops:
            all_results.extend(op.technique_results)

        # Per-tactic table rows
        tactic_rows = ""
        for tactic, tc in sorted(report.by_tactic.items()):
            if tc.simulated == 0:
                continue
            bar = _bar(tc.coverage_pct)
            row_class = "good" if tc.coverage_pct >= 80 else ("moderate" if tc.coverage_pct >= 50 else "critical")
            tactic_rows += f"""
            <tr class="{row_class}">
                <td>{tactic}</td>
                <td>{tc.simulated}</td>
                <td>{tc.detected}</td>
                <td>{tc.simulated - tc.detected}</td>
                <td>{tc.coverage_pct:.1f}%</td>
                <td class="bar">{bar}</td>
            </tr>"""

        # Critical gaps
        gap_rows = ""
        for r in report.critical_gaps[:20]:
            priority = TECHNIQUE_PRIORITY.get(r.technique_id, "medium")
            p_class = {"critical": "p-critical", "high": "p-high"}.get(priority, "p-medium")
            rec = _get_recommendation(r.technique_id)
            gap_rows += f"""
            <tr>
                <td class="mono">{r.technique_id}</td>
                <td>{r.technique_name}</td>
                <td>{r.tactic.title()}</td>
                <td><span class="badge {p_class}">{priority.upper()}</span></td>
                <td>{rec}</td>
            </tr>"""

        # Trending
        trending_up_html = ""
        if report.trending_up:
            items = "".join(f"<span class='badge up'>{t}</span> " for t in report.trending_up)
            trending_up_html = f"<div class='trend-section'><h3>📈 Newly Detected (vs last run)</h3>{items}</div>"

        trending_down_html = ""
        if report.trending_down:
            items = "".join(f"<span class='badge down'>{t}</span> " for t in report.trending_down)
            trending_down_html = f"<div class='trend-section'><h3>📉 Newly Missed (vs last run)</h3>{items}</div>"

        # All results table
        results_rows = ""
        for r in sorted(all_results, key=lambda x: (x.tactic, x.technique_id)):
            status_icon = "✅" if r.detection_fired else ("⚠️" if r.simulated else "⬜")
            sim_icon = "✓" if r.simulated else "—"
            row_class = "detected" if r.detection_fired else ("gap" if r.gap else "not-run")
            results_rows += f"""
            <tr class="{row_class}">
                <td class="mono">{r.technique_id}</td>
                <td>{r.technique_name}</td>
                <td>{r.tactic.title()}</td>
                <td>{sim_icon} {r.sim_status}</td>
                <td>{status_icon} {"Detected" if r.detection_fired else ("GAP" if r.gap else "—")}</td>
                <td class="mono small">{r.alert_name or ""}</td>
            </tr>"""

        overall = report.overall_coverage_pct
        badge = _severity_badge(overall)
        op_name = ops[0].operation_name if ops else "Unknown"
        profile_name = ops[0].adversary_profile if ops else "Unknown"
        gen_at = report.generated_at.strftime("%Y-%m-%d %H:%M UTC")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Purple Team Coverage Report</title>
<style>
  :root {{
    --green: #00c176; --red: #ff6666; --yellow: #ffc107;
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #c9d1d9; --muted: #8b949e; --accent: #58a6ff;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; padding: 2rem; }}
  h1 {{ font-size: 1.8rem; color: var(--accent); margin-bottom: 0.25rem; }}
  h2 {{ font-size: 1.2rem; color: var(--text); margin: 2rem 0 0.75rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }}
  h3 {{ font-size: 1rem; color: var(--muted); margin: 1rem 0 0.5rem; }}
  .meta {{ color: var(--muted); font-size: 0.85rem; margin-bottom: 2rem; }}
  .hero {{ display: flex; gap: 3rem; align-items: center; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 2rem; margin-bottom: 2rem; }}
  .big-pct {{ font-size: 5rem; font-weight: 900; line-height: 1; }}
  .big-pct.good {{ color: var(--green); }}
  .big-pct.moderate {{ color: var(--yellow); }}
  .big-pct.critical {{ color: var(--red); }}
  .hero-meta {{ color: var(--muted); font-size: 0.9rem; line-height: 1.8; }}
  .hero-meta strong {{ color: var(--text); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; margin-bottom: 2rem; }}
  th {{ background: var(--surface); color: var(--muted); text-align: left; padding: 0.6rem 0.8rem; border: 1px solid var(--border); font-weight: 600; text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }}
  td {{ padding: 0.5rem 0.8rem; border: 1px solid var(--border); vertical-align: middle; }}
  tr:hover td {{ background: rgba(255,255,255,0.03); }}
  tr.good td {{ border-left: 3px solid var(--green); }}
  tr.moderate td {{ border-left: 3px solid var(--yellow); }}
  tr.critical td {{ border-left: 3px solid var(--red); }}
  tr.detected td {{ background: rgba(0,193,118,0.05); }}
  tr.gap td {{ background: rgba(255,102,102,0.07); }}
  .bar {{ font-family: monospace; color: var(--green); font-size: 0.8rem; letter-spacing: -1px; }}
  .mono {{ font-family: 'Cascadia Code', 'Fira Code', monospace; font-size: 0.82rem; }}
  .small {{ font-size: 0.78rem; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.03em; }}
  .p-critical {{ background: rgba(255,102,102,0.25); color: #ff6666; }}
  .p-high {{ background: rgba(255,193,7,0.25); color: #ffc107; }}
  .p-medium {{ background: rgba(88,166,255,0.15); color: #58a6ff; }}
  .badge.up {{ background: rgba(0,193,118,0.2); color: var(--green); }}
  .badge.down {{ background: rgba(255,102,102,0.2); color: var(--red); }}
  .trend-section {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }}
  .footer {{ margin-top: 3rem; text-align: center; color: var(--muted); font-size: 0.8rem; }}
</style>
</head>
<body>
<h1>🔴🔵 Purple Team Coverage Report</h1>
<p class="meta">Generated: {gen_at} | Operation: <strong>{op_name}</strong> | Profile: <strong>{profile_name}</strong></p>

<div class="hero">
  <div class="big-pct {'good' if overall>=80 else ('moderate' if overall>=50 else 'critical')}">{overall:.1f}%</div>
  <div class="hero-meta">
    <strong>Overall Detection Rate</strong><br>
    {badge}<br><br>
    Simulated: <strong>{ops[0].simulated_count if ops else 0}</strong> techniques<br>
    Detected: <strong>{ops[0].detected_count if ops else 0}</strong> techniques<br>
    Missed (gaps): <strong>{ops[0].missed_count if ops else 0}</strong> techniques<br>
    Critical gaps: <strong>{len(report.critical_gaps)}</strong>
  </div>
</div>

<h2>Detection by Tactic</h2>
<table>
  <thead><tr><th>Tactic</th><th>Simulated</th><th>Detected</th><th>Missed</th><th>Coverage %</th><th>Visual</th></tr></thead>
  <tbody>{tactic_rows}</tbody>
</table>

<h2>Critical Gaps — Immediate Action Required</h2>
<table>
  <thead><tr><th>Technique ID</th><th>Name</th><th>Tactic</th><th>Priority</th><th>Recommendation</th></tr></thead>
  <tbody>{gap_rows}</tbody>
</table>

{trending_up_html}
{trending_down_html}

<h2>Full Results — This Run</h2>
<table>
  <thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Simulation</th><th>Detection</th><th>Alert Rule</th></tr></thead>
  <tbody>{results_rows}</tbody>
</table>

<div class="footer">Purple Team Framework · ATT&CK v14 · {gen_at}</div>
</body>
</html>"""

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(html)

    def generate_json(self, report: CoverageReport, output_path: str) -> None:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(report.model_dump_json(indent=2))

    def generate_markdown_summary(self, report: CoverageReport) -> str:
        ops = report.operation_results
        op = ops[0] if ops else None
        simulated = op.simulated_count if op else 0
        detected = op.detected_count if op else 0

        # Best/worst tactic
        tactic_with_sims = [(t, tc) for t, tc in report.by_tactic.items() if tc.simulated > 0]
        if tactic_with_sims:
            best = max(tactic_with_sims, key=lambda x: x[1].coverage_pct)
            worst = min(tactic_with_sims, key=lambda x: x[1].coverage_pct)
        else:
            best = worst = ("N/A", None)

        top_gap_ids = [r.technique_id for r in report.critical_gaps[:5]]

        lines = [
            f"## Purple Team Run Summary",
            f"",
            f"**Overall: {report.overall_coverage_pct:.1f}% detection rate ({detected}/{simulated} techniques)**",
            f"",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Simulated | {simulated} |",
            f"| Detected | {detected} |",
            f"| Missed | {simulated - detected} |",
            f"| Critical gaps | {len(report.critical_gaps)} |",
        ]

        if best[1]:
            lines.append(f"| Best tactic | {best[0]} ({best[1].coverage_pct:.0f}%) |")
        if worst[1]:
            lines.append(f"| Worst tactic | {worst[0]} ({worst[1].coverage_pct:.0f}%) |")

        if top_gap_ids:
            lines.append(f"")
            lines.append(f"**Top gaps:** `{'`, `'.join(top_gap_ids)}`")

        if report.trending_up:
            lines.append(f"")
            lines.append(f"📈 **Newly detected:** `{'`, `'.join(report.trending_up)}`")
        if report.trending_down:
            lines.append(f"")
            lines.append(f"📉 **Newly missed:** `{'`, `'.join(report.trending_down)}`")

        return "\n".join(lines)


def _get_recommendation(technique_id: str) -> str:
    recs: dict[str, str] = {
        "T1059.001": "Deploy PowerShell Script Block Logging (Event 4104); alert on -EncodedCommand usage",
        "T1059.003": "Monitor cmd.exe spawned from Office apps or unusual parents",
        "T1003.001": "Alert on lsass.exe access from non-Windows processes; deploy Credential Guard",
        "T1003.002": "Detect reg.exe exporting SAM/SYSTEM hives; monitor VSS shadow copy access",
        "T1078":     "Enable MFA; alert on logins outside business hours or unusual geo-locations",
        "T1078.002": "Correlate domain account logins with threat intel; watch for impossible travel",
        "T1190":     "Deploy WAF rules; alert on exploit signatures in web server logs",
        "T1547.001": "Monitor registry Run key writes via Sysmon Event ID 13",
        "T1070.001": "Alert on System event log cleared (Event 1102) and Security log cleared (Event 1100)",
        "T1112":     "Monitor registry modifications to sensitive keys; alert on unusual reg.exe usage",
        "T1110.001": "Enable account lockout policies; alert on >5 failed logins within 60 seconds",
        "T1110.003": "Alert on distributed failed logins across multiple accounts from single source",
        "T1021.001": "Alert on RDP from unusual sources; deploy Network Level Authentication",
        "T1021.002": "Monitor lateral movement via Admin shares; alert on net use commands",
        "T1550.002": "Detect pass-the-hash via NTLMv1 authentication or unusual NTLM patterns",
        "T1041":     "Alert on large data transfers to external IPs from internal systems",
        "T1486":     "Monitor for mass file encryption; detect shadow copy deletion (vssadmin)",
        "T1490":     "Alert on vssadmin.exe delete shadows and bcdedit recovery modifications",
        "T1566.001": "Deploy email sandbox analysis; alert on Office macros in email attachments",
        "T1566.002": "Enable Safe Links; block newly registered domains in email filters",
        "T1053.005": "Monitor schtasks.exe and Task Scheduler Event IDs 106, 200, 201",
        "T1082":     "Context-based alerting: systeminfo/hostname from suspicious processes only",
        "T1083":     "Alert on dir/ls commands combined with other discovery techniques (chain)",
        "T1005":     "Alert on bulk file access patterns from service accounts or unusual processes",
        "T1558.003": "Deploy Kerberoasting detection via Event 4769 with RC4 encryption type",
        "T1569.002": "Monitor sc.exe and Service Control Manager for new service creation",
        "T1562.001": "Alert on AV/EDR process termination or registry modifications disabling tools",
        "T1505.003": "Monitor web-accessible directories for new .aspx/.php/.jsp files",
    }
    return recs.get(technique_id, "Review detection coverage; consult ATT&CK mitigation guidance")
