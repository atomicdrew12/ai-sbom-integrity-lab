#!/usr/bin/env python3
"""Render a pure-Python dark-mode SVG executive scorecard from audit_report.json and eval_report.json."""

from html import escape
import json
from pathlib import Path


def pill(x: int, y: int, text: str, bg: str, fg: str, width: int = 86) -> str:
    return (
        f'<rect x="{x}" y="{y}" width="{width}" height="22" rx="11" fill="{bg}"/>'
        f'<text x="{x + width // 2}" y="{y + 15}" text-anchor="middle" '
        f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" fill="{fg}">{escape(text)}</text>'
    )


def main() -> None:
    audit = json.loads(Path("audit_report.json").read_text(encoding="utf-8"))
    ev = json.loads(Path("eval_report.json").read_text(encoding="utf-8"))
    s = audit["summary"]

    rows = []
    y = 228
    for pkg in audit["packages"]:
        dec = pkg["decision"]
        dec_bg, dec_fg = ("#064e3b", "#34d399") if dec == "APPROVE" else ("#7f1d1d", "#fca5a5")
        integ = pkg["integrity"]
        int_bg, int_fg = ("#1e3a5f", "#7dd3fc") if integ == "VERIFIED" else ("#78350f", "#fcd34d")
        if integ == "TAMPERED":
            int_bg, int_fg = "#7f1d1d", "#fca5a5"
        codes = ", ".join(pkg["finding_codes"]) if pkg["finding_codes"] else "CLEAN"
        if len(codes) > 46:
            codes = codes[:43] + "..."

        rows.append(
            f'<rect x="28" y="{y - 16}" width="864" height="36" rx="8" fill="#111827" stroke="#1f2937"/>'
            f'<text x="42" y="{y + 6}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" fill="#f9fafb">{escape(pkg["package"])}</text>'
            f'<text x="255" y="{y + 6}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" fill="#9ca3af">{escape(pkg["format"])}</text>'
            + pill(390, y - 9, integ, int_bg, int_fg, 92)
            + pill(494, y - 9, dec, dec_bg, dec_fg, 80)
            + f'<text x="588" y="{y + 6}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" fill="#d1d5db">{escape(codes)}</text>'
        )
        y += 42

    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="920" height="530" viewBox="0 0 920 530">
  <rect width="920" height="530" rx="16" fill="#0b1120"/>
  <rect x="1" y="1" width="918" height="528" rx="15" fill="none" stroke="#1e293b" stroke-width="2"/>

  <text x="28" y="42" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="22" font-weight="700" fill="#f8fafc">AI-BOM &amp; Model Supply-Chain Integrity Scorecard</text>
  <text x="28" y="64" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="12" fill="#94a3b8">Static Pickle Disassembly · SafeTensors &amp; GGUF Header Verification · SHA-256 Drift · Chat-Template Audit</text>

  <g>
    <rect x="28" y="84" width="204" height="78" rx="10" fill="#111827" stroke="#1f2937"/>
    <text x="44" y="108" font-family="-apple-system,sans-serif" font-size="11" fill="#94a3b8">MODELS AUDITED</text>
    <text x="44" y="144" font-family="ui-monospace,monospace" font-size="28" font-weight="700" fill="#38bdf8">{s["total_packages"]}</text>

    <rect x="248" y="84" width="204" height="78" rx="10" fill="#111827" stroke="#1f2937"/>
    <text x="264" y="108" font-family="-apple-system,sans-serif" font-size="11" fill="#94a3b8">GATE BLOCKED / APPROVED</text>
    <text x="264" y="144" font-family="ui-monospace,monospace" font-size="28" font-weight="700" fill="#f87171">{s["blocked"]} <tspan fill="#64748b" font-size="18">/</tspan> <tspan fill="#34d399">{s["approved"]}</tspan></text>

    <rect x="468" y="84" width="204" height="78" rx="10" fill="#111827" stroke="#1f2937"/>
    <text x="484" y="108" font-family="-apple-system,sans-serif" font-size="11" fill="#94a3b8">EVAL SUITE PASSED</text>
    <text x="484" y="144" font-family="ui-monospace,monospace" font-size="28" font-weight="700" fill="#34d399">{ev["passed"]}/{ev["total_checks"]}</text>

    <rect x="688" y="84" width="204" height="78" rx="10" fill="#111827" stroke="#1f2937"/>
    <text x="704" y="108" font-family="-apple-system,sans-serif" font-size="11" fill="#94a3b8">FALSE POSITIVE RATE</text>
    <text x="704" y="144" font-family="ui-monospace,monospace" font-size="28" font-weight="700" fill="#a78bfa">{ev["false_positive_rate_pct"]}%</text>
  </g>

  <text x="42" y="196" font-family="ui-monospace,monospace" font-size="11" font-weight="700" fill="#64748b">PACKAGE</text>
  <text x="255" y="196" font-family="ui-monospace,monospace" font-size="11" font-weight="700" fill="#64748b">FORMAT</text>
  <text x="394" y="196" font-family="ui-monospace,monospace" font-size="11" font-weight="700" fill="#64748b">INTEGRITY</text>
  <text x="498" y="196" font-family="ui-monospace,monospace" font-size="11" font-weight="700" fill="#64748b">GATE</text>
  <text x="588" y="196" font-family="ui-monospace,monospace" font-size="11" font-weight="700" fill="#64748b">FINDING CODES</text>

  {"".join(rows)}

  <rect x="28" y="476" width="864" height="32" rx="8" fill="#0f172a" stroke="#1e293b"/>
  <text x="460" y="496" text-anchor="middle" font-family="ui-monospace,monospace" font-size="11" fill="#94a3b8">OWASP LLM03 · MITRE ATLAS AML.T0010 · NIST AI RMF (MAP 4.1 / MEASURE 2.6 / MANAGE 4.1) · EU AI Act Art. 53 · CycloneDX 1.6</text>
</svg>
'''
    Path("supply_chain_scorecard.svg").write_text(svg, encoding="utf-8")
    print("Saved supply_chain_scorecard.svg")


if __name__ == "__main__":
    main()
