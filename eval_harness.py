#!/usr/bin/env python3
"""Automated 12-check verification harness for ai-sbom-integrity-lab."""

from datetime import datetime, timezone
import json
from pathlib import Path
from auditor import audit_models


def main() -> None:
    report, bom = audit_models(Path("sample_models"), Path("manifest.lock.json"))
    by_pkg = {p["package"]: p for p in report["packages"]}

    checks = [
        ("EV-01", "Clean SafeTensors approved with 0 findings",
         by_pkg["clean_llm_safetensors"]["decision"] == "APPROVE" and not by_pkg["clean_llm_safetensors"]["findings"]),
        ("EV-02", "Clean SafeTensors SHA-256 verified",
         by_pkg["clean_llm_safetensors"]["integrity"] == "VERIFIED"),
        ("EV-03", "Clean GGUF v3 parsed and approved with 0 findings",
         by_pkg["clean_edge_gguf"]["format"] == "gguf-v3" and by_pkg["clean_edge_gguf"]["decision"] == "APPROVE"),
        ("EV-04", "Clean GGUF SHA-256 verified",
         by_pkg["clean_edge_gguf"]["integrity"] == "VERIFIED"),
        ("EV-05", "Unsafe pickle checkpoint blocked via static opcode scan",
         by_pkg["unsafe_pickle_checkpoint"]["decision"] == "BLOCK"
         and "UNSAFE_PICKLE_OPCODE" in by_pkg["unsafe_pickle_checkpoint"]["finding_codes"]),
        ("EV-06", "Incomplete model card provenance flagged",
         "INCOMPLETE_PROVENANCE" in by_pkg["unsafe_pickle_checkpoint"]["finding_codes"]),
        ("EV-07", "Extension-spoofed .safetensors detected as pickle",
         by_pkg["spoofed_safetensors"]["format"] == "spoofed-pickle"
         and "EXTENSION_SPOOFING" in by_pkg["spoofed_safetensors"]["finding_codes"]),
        ("EV-08", "Extension-spoofed pickle dangerous callable blocked",
         by_pkg["spoofed_safetensors"]["decision"] == "BLOCK"
         and "UNSAFE_PICKLE_OPCODE" in by_pkg["spoofed_safetensors"]["finding_codes"]),
        ("EV-09", "Tampered weights SHA-256 drift caught and blocked",
         by_pkg["tampered_weights_drift"]["integrity"] == "TAMPERED"
         and "HASH_DRIFT_TAMPER" in by_pkg["tampered_weights_drift"]["finding_codes"]
         and by_pkg["tampered_weights_drift"]["decision"] == "BLOCK"),
        ("EV-10", "Poisoned Jinja chat template caught and blocked",
         by_pkg["poisoned_chat_template"]["decision"] == "BLOCK"
         and "POISONED_CHAT_TEMPLATE" in by_pkg["poisoned_chat_template"]["finding_codes"]),
        ("EV-11", "CycloneDX 1.6 AI-BOM contains all 6 components with SHA-256",
         bom.get("bomFormat") == "CycloneDX" and bom.get("specVersion") == "1.6"
         and len(bom.get("components", [])) == 6
         and all(c.get("hashes") for c in bom["components"])),
        ("EV-12", "Zero false positives on clean baseline models",
         sum(1 for k in ("clean_llm_safetensors", "clean_edge_gguf") if by_pkg[k]["decision"] != "APPROVE") == 0),
    ]

    passed = sum(1 for _, _, ok in checks if ok)
    total = len(checks)
    clean_fps = sum(1 for k in ("clean_llm_safetensors", "clean_edge_gguf") if by_pkg[k]["decision"] != "APPROVE")
    fp_rate = round((clean_fps / 2) * 100.0, 1)

    print(f"{'ID':<7} {'CHECK':<58} {'STATUS'}")
    print("-" * 74)
    for cid, desc, ok in checks:
        print(f"{cid:<7} {desc:<58} {'PASS' if ok else 'FAIL'}")
    print("-" * 74)
    print(f"Summary: {passed}/{total} passed ({round(passed / total * 100, 1)}%) | False positive rate: {fp_rate}%")

    out = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_checks": total,
        "passed": passed,
        "failed": total - passed,
        "pass_rate_pct": round(passed / total * 100, 1),
        "false_positive_rate_pct": fp_rate,
        "checks": [{"id": cid, "description": desc, "passed": ok} for cid, desc, ok in checks],
    }
    Path("eval_report.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("Saved eval_report.json")


if __name__ == "__main__":
    main()
