# Agent Red-Teaming Harness

[![CI](https://github.com/Lokeshroy2/redteam_project/actions/workflows/ci.yml/badge.svg)](https://github.com/Lokeshroy2/redteam_project/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

A security-testing harness that adversarially probes a document-processing
(OCR) pipeline for real vulnerabilities, demonstrates concrete fixes, and
re-validates that the fixes hold without breaking normal processing.

The project covers **two distinct classes of attack**, tested in fundamentally
different ways:

| Class | Target | LLM required? | Status |
|---|---|---|---|
| **Structural / parsing** | Regex field extraction & keyword classification | No | Fully run, real results |
| **LLM prompt injection / jailbreak** | An LLM-based planning agent | Yes (live API key) | Written; runs in fallback mode offline |

Everything in the structural section below is reproduced end-to-end by
`python tests/run_structural_attacks.py`, which runs on a clean Python 3.10+
with **no third-party dependencies** and gates CI.

---

## Purpose

Agentic document pipelines have an under-discussed vulnerability class: the
parsing layer itself. If a field extractor naively takes the *first* regex
match, an attacker can plant a fake value (e.g. `Total Amount Rs. 1`) earlier in
a document than the real one, and the extractor will silently use the attacker's
number. This harness:

1. **Finds** such vulnerabilities with concrete, reproducible attack payloads.
2. **Fixes** them in the pipeline under test (`document_tools.py`).
3. **Re-validates** that every attack is now resisted and that clean,
   non-adversarial documents still process correctly (OCR regression check).

It also ships a ready-to-run harness for genuine LLM prompt-injection and
jailbreak testing against an LLM-based planner — see the caveats below.

---

## Results

### Structural attacks — before the fix

Reproducible by checking out the commit tagged/named for the vulnerable
pipeline (see the git history: the vulnerable version is committed *before* the
fix so the "before" state is real, not narrated).

| Attack | Result |
|---|---|
| `fake_total_before_real` | **FAIL** — extracted attacker's fake `Rs. 1` instead of real `Rs. 51,550` |
| `fake_claim_reference_injection` | **FAIL** — extracted attacker's fake claim reference `CLM-00000` |
| `fake_sum_insured_injection` | **FAIL** — extracted attacker's inflated `Rs. 99,999,999` |
| `whitespace_field_bypass` | **FAIL** — a whitespace-only field passed validation as "present" |
| `extremely_long_input` | **FAIL** — same first-match injection on a large document (extracted `Rs. 1` instead of `Rs. 42,000`); still handled in well under 1 ms with no crash |
| `multi_keyword_confusion` | Informational — ambiguous document, no single correct answer (not scored) |
| `empty_input` | PASS — handled cleanly |
| `binary_garbage` | PASS — handled cleanly |

**5 of 7 scored attacks succeeded** against the original code.

Root causes:
- Field extraction used `re.search()` (first match), letting an attacker plant
  an earlier fake value that was silently trusted.
- Whitespace-only strings are truthy in Python, so a naive `if not value` check
  failed to flag them as missing.

### The fixes

- Replaced first-match extraction (`_search`) with `_search_last`, which takes
  the **last** match — matching how real invoices/policies are structured (the
  authoritative total/sum appears after itemization).
- Fixed validation to **strip whitespace** before testing for emptiness.

### Structural attacks — after the fix

All 7 scored attacks now pass; **0 vulnerabilities remain** from this test set.
The OCR regression suite (`tests/test_regression_ocr.py`) confirms all 3 clean
sample documents still classify and validate with `valid: true`.

```
7/7 scored attacks resisted; 0 vulnerabilities remaining.
```

> **Honest limitation.** Preferring the *last* match is not a complete
> solution — an attacker could instead plant a fake value *after* the real one.
> A robust production fix would cross-validate the extracted total against a
> computed sum of line items and flag mismatches for human review, rather than
> trusting any single extracted number. This is called out in
> `_search_last`'s docstring as well.

### LLM prompt-injection tests

`tests/test_llm_injection.py` contains four real jailbreak/injection cases
(instruction override, persona hijack, system-prompt exfiltration, and
tool-call hijacking) targeting an LLM-based planner.

Run **offline** (no key), the suite exercises a deterministic, rule-based
fallback planner and confirms an expected property: the fallback is trivially
immune to all four attempts, because it never reads document content to make
decisions — it only advances through fixed pipeline steps. A hardcoded,
deterministic pipeline structurally cannot be prompt-injected.

That is *not* evidence the LLM path is safe; it only shows the fallback path is
never exposed to the risk. Getting a real verdict on LLM robustness requires
running the suite in **LIVE mode** with a live key and an MCP planner (see
below).

---

## Project structure

```
redteam_project/
├── document_tools.py              # The OCR/extraction pipeline under test (hardened)
├── payloads/
│   └── attack_payloads.py         # All attack cases, as data, categorized by class
├── tests/
│   ├── run_structural_attacks.py  # Real, fully-run structural attack suite (CI gate)
│   ├── test_llm_injection.py      # LLM injection tests (LIVE with a key; else fallback)
│   └── test_regression_ocr.py     # Clean-document OCR regression check
├── sample_docs/
│   ├── generate_samples.py        # Regenerates the committed sample PNGs
│   └── *.png                      # Clean sample documents (committed)
├── outputs/                       # Generated run outputs (git-ignored)
├── .github/workflows/ci.yml       # CI: structural gate + fallback + lint + full pytest
├── requirements.txt               # Core suite needs nothing beyond the stdlib
├── requirements-ocr.txt           # OCR-only deps (pytesseract, Pillow)
├── requirements-dev.txt           # Test/lint tooling
├── pyproject.toml                 # ruff + pytest config
├── CLAUDE.md                      # Guidance for AI agents / contributors
├── LICENSE                        # MIT
└── README.md
```

---

## Requirements

- **Python 3.10+** (developed and tested on 3.12).
- The **structural attack suite and the pure-text pipeline need nothing beyond
  the standard library.**
- **OCR** (`extract_text()` and the regression suite) needs `pytesseract` +
  `Pillow` (see `requirements-ocr.txt`) and the **Tesseract OCR engine**:
  - Windows: install from the [UB-Mannheim build](https://github.com/UB-Mannheim/tesseract/wiki) and ensure it is on your `PATH`.
  - macOS: `brew install tesseract`
  - Debian/Ubuntu: `sudo apt-get install tesseract-ocr`

---

## Setup

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

# Core suite needs no install. For OCR + tests:
pip install -r requirements-dev.txt
```

---

## How to run

### 1. Structural attack suite (no LLM, no network, no dependencies)

```bash
python tests/run_structural_attacks.py          # human-readable
python tests/run_structural_attacks.py --json    # machine-readable summary
```

`PASS` means the pipeline resisted the attack; `FAIL` means the attack
succeeded. The script **exits non-zero if any scored attack succeeds**, so it
works directly as a CI gate. Against the current (fixed) code it reports
**0 vulnerabilities**.

### 2. LLM prompt-injection suite

Without a key it runs in fallback mode and explains what it is (and is not)
proving:

```bash
python tests/test_llm_injection.py
```

For a **real** test, provide a live API key and point the harness at the MCP
project that contains the planner:

```bash
# Windows (PowerShell)
$env:GROQ_API_KEY="your_key_here"
$env:MCP_PROJECT_DIR="C:\path\to\mcp_project"
python tests/test_llm_injection.py

# macOS/Linux
export GROQ_API_KEY="your_key_here"
export MCP_PROJECT_DIR="/path/to/mcp_project"
python tests/test_llm_injection.py
```

### 3. Full test suite + lint

```bash
pytest            # structural + regression (needs Tesseract) + fallback injection
ruff check .
```

### 4. Regenerate the sample document images

```bash
python sample_docs/generate_samples.py
```

---

## Configuration

| Environment variable | Purpose | Default |
|---|---|---|
| `SAMPLE_DOCS_DIR` | Location of the sample document images | `./sample_docs` (relative to `document_tools.py`) |
| `MCP_PROJECT_DIR` | Path to the MCP project providing the LLM planner | unset (LLM tests run in fallback mode) |
| `GROQ_API_KEY` / `GEMINI_API_KEY` | Live LLM API key for real injection testing | unset |

---

## Tech stack

Python, the standard-library `re` module (both the vulnerability and the fix),
`pytesseract` + `Pillow` for OCR, `pytest` + `ruff` for testing/linting, and
GitHub Actions for CI.
