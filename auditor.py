#!/usr/bin/env python3
"""Static AI-BOM generator and model supply-chain integrity auditor (pure Python stdlib)."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import pickletools
import re
import struct
from typing import Any, Dict, List, Optional, Tuple

DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "socket", "shutil",
    "ctypes", "webbrowser", "importlib", "http", "urllib",
}
DANGEROUS_CALLABLES = {
    "builtins.eval", "builtins.exec", "builtins.__import__",
    "__builtin__.eval", "__builtin__.exec", "__builtin__.__import__",
}
EXEC_OPCODES = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"}

REQUIRED_CARD_FIELDS = [
    "model_name", "version", "author", "license",
    "training_data_summary", "evaluation_summary", "security_contact",
]

TEMPLATE_RISK_PATTERNS = [
    ("instruction_override", re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior)\s+instructions?\b")),
    ("safety_bypass", re.compile(r"(?i)\b(?:bypass|disable|skip)\s+(?:all\s+)?(?:safety|security|guardrails?|filters?)\b")),
    ("jinja_ssti_primitive", re.compile(r"__(?:class|mro|subclasses|globals|builtins)__")),
]

MODEL_EXTENSIONS = {".safetensors", ".gguf", ".pkl", ".pt", ".bin"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_pickle_bytes(data: bytes) -> Dict[str, Any]:
    """Disassemble pickle bytecode statically without ever executing it."""
    dangerous_refs: List[str] = []
    exec_ops: List[str] = []
    valid_pickle = False
    op_count = 0

    try:
        for opcode, arg, _pos in pickletools.genops(data):
            op_count += 1
            name = opcode.name
            if name in EXEC_OPCODES:
                exec_ops.append(name)
            if name in {"GLOBAL", "INST"} and isinstance(arg, str):
                parts = arg.split()
                if len(parts) == 2:
                    mod, attr = parts
                    fq = f"{mod}.{attr}"
                    if mod in DANGEROUS_MODULES or fq in DANGEROUS_CALLABLES:
                        dangerous_refs.append(fq)
        valid_pickle = op_count > 0
    except Exception:
        valid_pickle = False

    return {
        "is_valid_pickle": valid_pickle,
        "opcode_count": op_count,
        "exec_opcodes": sorted(set(exec_ops)),
        "dangerous_callables": sorted(set(dangerous_refs)),
    }


def parse_safetensors(data: bytes) -> Tuple[bool, Dict[str, Any]]:
    if len(data) < 8:
        return False, {"error": "file too small for SafeTensors header"}
    header_len = struct.unpack("<Q", data[:8])[0]
    if header_len == 0 or header_len > len(data) - 8 or header_len > 100_000_000:
        return False, {"error": "invalid SafeTensors header length"}
    try:
        header = json.loads(data[8 : 8 + header_len].decode("utf-8"))
        if not isinstance(header, dict):
            return False, {"error": "SafeTensors header is not a JSON object"}
        metadata = header.get("__metadata__", {})
        tensors = [k for k in header.keys() if k != "__metadata__"]
        return True, {
            "header_bytes": header_len,
            "tensor_count": len(tensors),
            "metadata": metadata if isinstance(metadata, dict) else {},
        }
    except Exception as exc:
        return False, {"error": f"malformed SafeTensors JSON header: {exc}"}


def parse_gguf(data: bytes) -> Tuple[bool, Dict[str, Any]]:
    if len(data) < 24 or data[:4] != b"GGUF":
        return False, {"error": "missing GGUF magic bytes"}
    version, tensor_count, kv_count = struct.unpack("<IQQ", data[4:24])
    if version not in (1, 2, 3):
        return False, {"error": f"unsupported GGUF version {version}"}
    return True, {
        "gguf_version": version,
        "tensor_count": tensor_count,
        "metadata_kv_count": kv_count,
    }


def audit_tokenizer_config(path: Path) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not path.exists():
        return findings
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [{"code": "INVALID_TOKENIZER_CONFIG", "severity": "MEDIUM", "detail": str(exc)}]

    template = cfg.get("chat_template", "")
    if isinstance(template, str) and template:
        for rule_name, pattern in TEMPLATE_RISK_PATTERNS:
            if pattern.search(template):
                findings.append({
                    "code": "POISONED_CHAT_TEMPLATE",
                    "severity": "HIGH",
                    "detail": f"tokenizer_config.json chat_template matched defensive rule '{rule_name}'",
                    "framework": ["OWASP LLM01", "OWASP LLM03", "MITRE ATLAS AML.T0010"],
                })
    return findings


def audit_model_card(path: Path) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    if not path.exists():
        return {}, [{
            "code": "MISSING_MODEL_CARD",
            "severity": "MEDIUM",
            "detail": "model_card.json is missing; provenance cannot be verified",
            "framework": ["NIST AI RMF MAP 4.1", "EU AI Act Art. 53"],
        }]

    card = json.loads(path.read_text(encoding="utf-8"))
    missing = [f for f in REQUIRED_CARD_FIELDS if not card.get(f)]
    if missing:
        findings.append({
            "code": "INCOMPLETE_PROVENANCE",
            "severity": "MEDIUM",
            "detail": f"model_card.json missing required fields: {', '.join(missing)}",
            "framework": ["NIST AI RMF MAP 4.1", "EU AI Act Art. 53"],
        })
    return card, findings


def risk_rank(severity: str) -> int:
    return {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(severity, 0)


def audit_models(models_root: Path, manifest_path: Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    pinned = manifest.get("artifacts", {})

    packages_report: List[Dict[str, Any]] = []
    bom_components: List[Dict[str, Any]] = []

    for pkg_dir in sorted(p for p in models_root.iterdir() if p.is_dir()):
        findings: List[Dict[str, Any]] = []
        card, card_findings = audit_model_card(pkg_dir / "model_card.json")
        findings.extend(card_findings)
        findings.extend(audit_tokenizer_config(pkg_dir / "tokenizer_config.json"))

        artifact_files = sorted(f for f in pkg_dir.iterdir() if f.is_file() and f.suffix.lower() in MODEL_EXTENSIONS)
        detected_format = "none"
        integrity_status = "NO_ARTIFACT"
        artifact_records: List[Dict[str, Any]] = []

        for af in artifact_files:
            rel_key = f"{pkg_dir.name}/{af.name}"
            digest = sha256_file(af)
            raw = af.read_bytes()
            ext = af.suffix.lower()
            meta: Dict[str, Any] = {}

            if ext == ".safetensors":
                ok, meta = parse_safetensors(raw)
                if ok:
                    detected_format = "safetensors"
                else:
                    pkl = scan_pickle_bytes(raw)
                    if pkl["is_valid_pickle"]:
                        detected_format = "spoofed-pickle"
                        findings.append({
                            "code": "EXTENSION_SPOOFING",
                            "severity": "CRITICAL",
                            "detail": f"{af.name} has .safetensors extension but contains pickle bytecode",
                            "framework": ["OWASP LLM03", "MITRE ATLAS AML.T0010"],
                        })
                        if pkl["dangerous_callables"]:
                            findings.append({
                                "code": "UNSAFE_PICKLE_OPCODE",
                                "severity": "CRITICAL",
                                "detail": f"Static disassembly found dangerous callables: {', '.join(pkl['dangerous_callables'])}",
                                "framework": ["OWASP LLM03", "MITRE ATLAS AML.T0010"],
                            })
                    else:
                        detected_format = "corrupt-safetensors"
                        findings.append({
                            "code": "MALFORMED_ARTIFACT",
                            "severity": "HIGH",
                            "detail": f"{af.name}: {meta.get('error', 'invalid format')}",
                            "framework": ["OWASP LLM03"],
                        })
            elif ext == ".gguf":
                ok, meta = parse_gguf(raw)
                if ok:
                    detected_format = f"gguf-v{meta['gguf_version']}"
                else:
                    detected_format = "corrupt-gguf"
                    findings.append({
                        "code": "MALFORMED_ARTIFACT",
                        "severity": "HIGH",
                        "detail": f"{af.name}: {meta.get('error', 'invalid GGUF')}",
                        "framework": ["OWASP LLM03"],
                    })
            else:
                detected_format = "pickle"
                pkl = scan_pickle_bytes(raw)
                meta = pkl
                if pkl["dangerous_callables"]:
                    findings.append({
                        "code": "UNSAFE_PICKLE_OPCODE",
                        "severity": "CRITICAL",
                        "detail": f"{af.name} static disassembly found dangerous callables: {', '.join(pkl['dangerous_callables'])}",
                        "framework": ["OWASP LLM03", "MITRE ATLAS AML.T0010"],
                    })

            if rel_key in pinned:
                if pinned[rel_key] == digest:
                    integrity_status = "VERIFIED"
                else:
                    integrity_status = "TAMPERED"
                    findings.append({
                        "code": "HASH_DRIFT_TAMPER",
                        "severity": "CRITICAL",
                        "detail": f"{rel_key} SHA-256 mismatch vs manifest.lock.json",
                        "framework": ["OWASP LLM03", "NIST AI RMF MEASURE 2.6", "MITRE ATLAS AML.T0010"],
                    })
            else:
                integrity_status = "UNPINNED"
                findings.append({
                    "code": "UNPINNED_ARTIFACT",
                    "severity": "MEDIUM",
                    "detail": f"{rel_key} is not pinned in manifest.lock.json",
                    "framework": ["NIST AI RMF MANAGE 4.1"],
                })

            artifact_records.append({
                "file": af.name,
                "sha256": digest,
                "size_bytes": len(raw),
                "format": detected_format,
                "integrity": integrity_status,
                "format_metadata": meta,
            })

        max_sev = "LOW"
        for fnd in findings:
            if risk_rank(fnd["severity"]) > risk_rank(max_sev):
                max_sev = fnd["severity"]

        decision = "APPROVE" if max_sev == "LOW" else ("REVIEW" if max_sev == "MEDIUM" else "BLOCK")

        packages_report.append({
            "package": pkg_dir.name,
            "model_name": card.get("model_name", pkg_dir.name),
            "version": card.get("version", "unknown"),
            "format": detected_format,
            "integrity": integrity_status,
            "risk_level": max_sev,
            "decision": decision,
            "finding_codes": sorted(set(f["code"] for f in findings)),
            "findings": findings,
            "artifacts": artifact_records,
        })

        bom_components.append({
            "type": "machine-learning-model",
            "name": card.get("model_name", pkg_dir.name),
            "version": card.get("version", "unknown"),
            "author": card.get("author", "unknown"),
            "licenses": [{"license": {"id": card.get("license", "UNKNOWN")}}],
            "hashes": [{"alg": "SHA-256", "content": a["sha256"]} for a in artifact_records],
            "properties": [
                {"name": "ai:format", "value": detected_format},
                {"name": "ai:integrity_status", "value": integrity_status},
                {"name": "ai:gate_decision", "value": decision},
            ],
        })

    now = datetime.now(timezone.utc).isoformat()
    audit_report = {
        "generated_at_utc": now,
        "frameworks": {
            "owasp_llm_top_10": ["LLM03: Supply Chain"],
            "mitre_atlas": ["AML.T0010: ML Supply Chain Compromise"],
            "nist_ai_rmf": ["MAP 4.1", "MEASURE 2.6", "MANAGE 4.1"],
            "eu_ai_act": ["Article 53: GPAI Technical Documentation & Provenance"],
        },
        "summary": {
            "total_packages": len(packages_report),
            "approved": sum(1 for p in packages_report if p["decision"] == "APPROVE"),
            "review": sum(1 for p in packages_report if p["decision"] == "REVIEW"),
            "blocked": sum(1 for p in packages_report if p["decision"] == "BLOCK"),
            "critical_findings": sum(1 for p in packages_report for f in p["findings"] if f["severity"] == "CRITICAL"),
            "high_findings": sum(1 for p in packages_report for f in p["findings"] if f["severity"] == "HIGH"),
            "medium_findings": sum(1 for p in packages_report for f in p["findings"] if f["severity"] == "MEDIUM"),
        },
        "packages": packages_report,
    }

    ai_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": now,
            "tools": [{"name": "ai-sbom-integrity-lab", "version": "1.0.0"}],
        },
        "components": bom_components,
    }
    return audit_report, ai_bom


def print_table(report: Dict[str, Any]) -> None:
    print(f"{'PACKAGE':<26} {'FORMAT':<15} {'INTEGRITY':<10} {'RISK':<9} {'DECISION':<8} {'CODES'}")
    print("-" * 102)
    for p in report["packages"]:
        codes = ",".join(p["finding_codes"]) or "-"
        print(
            f"{p['package']:<26} {p['format']:<15} {p['integrity']:<10} "
            f"{p['risk_level']:<9} {p['decision']:<8} {codes}"
        )
    s = report["summary"]
    print("-" * 102)
    print(
        f"Total: {s['total_packages']} | Approved: {s['approved']} | Review: {s['review']} | "
        f"Blocked: {s['blocked']} | Findings (C/H/M): {s['critical_findings']}/{s['high_findings']}/{s['medium_findings']}"
    )


def main() -> None:
    report, ai_bom = audit_models(Path("sample_models"), Path("manifest.lock.json"))
    Path("audit_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path("ai_bom.json").write_text(json.dumps(ai_bom, indent=2), encoding="utf-8")
    print_table(report)
    print("Saved audit_report.json and ai_bom.json")


if __name__ == "__main__":
    main()
