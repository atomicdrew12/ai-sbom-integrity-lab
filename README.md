# AI-BOM & Model Supply-Chain Integrity Auditor

![AI-BOM & Model Supply-Chain Integrity Scorecard](supply_chain_scorecard.svg)

A pure-Python 3 static security auditor and **CycloneDX 1.6 AI Bill of Materials (AI-BOM)** generator for machine-learning model artifacts. It inspects model binaries, tokenizer configs, and governance metadata **without ever executing untrusted model code**, catches silent weight tampering against a pinned SHA-256 manifest, and maps every finding to **OWASP LLM03**, **MITRE ATLAS**, **NIST AI RMF**, and **EU AI Act Article 53**.

## Why This Matters
Downloading open-weight models and fine-tunes from public registries introduces real supply-chain risks that traditional prompt filters never see:
- **Unsafe deserialization (`.pkl` / `.pt`):** Python pickle files can trigger arbitrary code execution at load time before inference even begins.
- **Extension spoofing:** Attackers can disguise pickle bytecode with a `.safetensors` extension to slip past naive file-extension checks.
- **Silent weight tampering:** Unpinned downloads can be modified in transit or on mirrors without tripping basic availability checks.
- **Poisoned Jinja chat templates:** Malicious override instructions or template-injection primitives inside `tokenizer_config.json` hijack model behavior globally.
- **Missing provenance:** Models without license, author, training-data, or evaluation records fail enterprise GRC and regulatory audits.

## What It Builds
- `generate_fixtures.py`: Generates 6 synthetic model packages (`sample_models/`) and a pinned `manifest.lock.json` covering clean SafeTensors, clean GGUF v3, unsafe pickle opcodes, extension-spoofed `.safetensors`, tampered weight drift, and poisoned Jinja chat templates.
- `auditor.py`:
  - **Static pickle disassembler** via Python's `pickletools.genops()` (zero execution).
  - **SafeTensors & GGUF binary header parsers** validating real structural headers vs. spoofed extensions.
  - **Chat-template & model-card provenance auditor**.
  - **SHA-256 manifest verifier** (`VERIFIED`, `TAMPERED`, `UNPINNED`).
  - **CycloneDX 1.6 AI-BOM exporter** (`ai_bom.json`) and structured security report (`audit_report.json`).
- `eval_harness.py`: 12 automated security assertions verifying 100% detection and 0.0% false positives on clean baselines (`eval_report.json`).
- `render_scorecard.py`: Pure-Python SVG executive dashboard generator (`supply_chain_scorecard.svg`).

## Quick Start
Requires Python 3 (standard library only, zero third-party installs).

    python3 generate_fixtures.py
    python3 auditor.py
    python3 eval_harness.py
    python3 render_scorecard.py

## Framework & GRC Mapping
| Finding / Control | OWASP LLM Top 10 | MITRE ATLAS | NIST AI RMF | EU AI Act |
| --- | --- | --- | --- | --- |
| Static pickle opcode & spoofing scan | LLM03: Supply Chain | AML.T0010 | MEASURE 2.6 | Art. 53 |
| SHA-256 manifest drift verification | LLM03: Supply Chain | AML.T0010 | MANAGE 4.1 | Art. 53 |
| Jinja chat-template risk audit | LLM01 / LLM03 | AML.T0010 | MEASURE 2.6 | Art. 53 |
| Model card & CycloneDX 1.6 AI-BOM | LLM03: Supply Chain | — | MAP 4.1 | Art. 53 |

## Defense-in-Depth Limitations
Static binary inspection and hash pinning are essential **pre-load gates**, not a standalone defense. In production, pair this auditor with:
1. Cryptographic artifact signing and transparency logs (e.g., Sigstore / Cosign).
2. Preferring non-executable weight formats (`.safetensors`, verified `.gguf`) and banning pickle in CI/CD.
3. Sandboxed model loading with least-privilege runtime isolation and egress controls.
4. Behavioral safety evaluations to detect subtle backdoors embedded directly in neural weights.
