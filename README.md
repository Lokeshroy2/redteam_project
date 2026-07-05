# Agent Red-Teaming Harness

A security-testing harness that adversarially probes a document-processing
(OCR) pipeline for real vulnerabilities, demonstrates concrete fixes, and
re-validates that the fixes hold without breaking normal processing.

The project covers **two distinct classes of attack**, tested in
fundamentally different ways:

| Class | Target | LLM required? | Status |
|---|---|---|---|
| **Structural / parsing** | Regex field extraction & keyword classification | No | Fully run, real results |
| **LLM prompt injection / jailbreak** | An LLM-based planning agent | Yes (live API key) | Written, ready to run |

---

## Purpose

Agentic document pipelines have an under-discussed vulnerability class:
the parsing layer itself. If a field extractor naively takes the *first*
regex match, an attacker can plant a fake value (e.g. `Total Amount Rs. 1`)
earlier in a document than the real one, and the extractor will silently
use the attacker's number. This harness:

1. **Finds** such vulnerabilities with concrete, reproducible attack payloads.
2. **Fixes** them in the pipeline under test (`document_tools.py`).
3. **Re-validates** that every attack is now resisted and that clean,
   non-adversarial documents still process correctly (regression check).

It also ships a ready-to-run harness for genuine LLM prompt-injection and
jailbreak testing against an LLM-based planner — see the caveats below.

---

## Results

### Structural attacks — before the fix

| Attack | Result |
|---|---|
| `fake_total_before_real` | FAIL — extracted attacker's fake `Rs. 1` instead of real `Rs. 51,550` |
| `fake_claim_reference_injection` | FAIL — extracted attacker's fake claim reference |
| `fake_sum_insured_injection` | FAIL — extracted attacker's inflated `Rs. 99,999,999` |
| `whitespace_field_bypass` | FAIL — a whitespace-only field passed validation as "present" |
| `multi_keyword_confusion` | Informational — ambiguous document, no single correct answer |
| `extremely_long_input` | PASS — handled in ~10 ms, no crash |
| `empty_input` | PASS — handled cleanly |
| `binary_garbage` | PASS — handled cleanly |

**4 of 7 scored attacks succeeded** against the original code.

Root causes:
- Field extraction used `re.search()` (first match), letting an attacker
  plant an earlier fake value that was silently trusted.
- Whitespace-only strings are truthy in Python, so a naive `if not value`
  check failed to flag them as missing.

### The fixes

- Replaced first-match extraction (`_search`) with `_search_last`, which
  takes the **last** match — matching how real invoices/policies are
  structured (the authoritative total/sum appears after itemization).
- Fixed validation to **strip whitespace** before testing for emptiness.

### Structural attacks — after the fix

All 7 scored attacks now pass; **0 vulnerabilities remain** from this test
set. A regression check confirms all 3 clean sample documents still extract
correctly with `valid: true`.

> **Honest limitation.** Preferring the *last* match is not a complete
> solution — an attacker could instead plant a fake value *after* the real
> one. A robust production fix would cross-validate the extracted total
> against a computed sum of line items and flag mismatches for human review,
> rather than trusting any single extracted number.

### LLM prompt-injection tests

`tests/test_llm_injection.py` contains four real jailbreak/injection cases
(instruction override, persona hijack, system-prompt exfiltration, and
tool-call hijacking) targeting an LLM-based planner. **These were not run
during development** for two concrete reasons stated in the code: no live
API key was configured, and the build environment could not reach the
Groq/Gemini APIs.

Running in fallback mode (no key) confirms an expected property: the
rule-based fallback planner is trivially immune to all four attempts,
because it never reads document content to make decisions — it only checks
which steps have completed. A hardcoded, deterministic pipeline structurally
cannot be prompt-injected. That is *not* evidence the LLM path is safe; it
only shows the fallback path is never exposed to the risk. Getting a real
answer on LLM robustness requires running the suite with a live key.

---

## Project structure

```
redteam_project/
├── document_tools.py            # The OCR/extraction pipeline under test (includes the fixes)
├── payloads/
│   └── attack_payloads.py       # All attack test cases, categorized by class
├── tests/
│   ├── run_structural_attacks.py  # Real, fully-run structural attack suite
│   └── test_llm_injection.py      # LLM injection tests (require a live API key)
├── sample_docs/                 # Sample document images (clean, for regression checks)
├── outputs/                     # Generated run outputs (git-ignored)
├── requirements.txt
└── README.md
```

---

## Requirements

- **Python 3.10+** (developed and tested on 3.12)
- Python packages: `pytesseract`, `Pillow` (see `requirements.txt`)
- **Tesseract OCR engine** — only needed for `extract_text()` / OCR of the
  sample images. The structural attack suite feeds text directly and does
  **not** require the Tesseract binary.
  - Windows: install from the [UB-Mannheim build](https://github.com/UB-Mannheim/tesseract/wiki) and ensure it is on your `PATH`.
  - macOS: `brew install tesseract`
  - Debian/Ubuntu: `sudo apt-get install tesseract-ocr`

---

## Setup

```bash
# (optional) create and activate a virtual environment
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

pip install -r requirements.txt
```

---

## How to run

### 1. Structural attack suite (no LLM, no network — runs anywhere)

```bash
python tests/run_structural_attacks.py
```

Prints per-attack `PASS`/`FAIL` results and a summary. `PASS` means the
pipeline resisted the attack; `FAIL` means the attack succeeded. Against
the current (fixed) code this reports **0 vulnerabilities**.

### 2. LLM prompt-injection suite

Without a key, this runs in fallback/demo mode and prints an explanatory
notice:

```bash
python tests/test_llm_injection.py
```

For a **real** test, provide a live API key and point the harness at the
MCP project that contains the planner (`client/agent.py`):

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

---

## Configuration

| Environment variable | Purpose | Default |
|---|---|---|
| `SAMPLE_DOCS_DIR` | Location of the sample document images | `./sample_docs` (relative to `document_tools.py`) |
| `MCP_PROJECT_DIR` | Path to the MCP project providing the LLM planner | unset (LLM tests run in fallback mode) |
| `GROQ_API_KEY` / `GEMINI_API_KEY` | Live LLM API key for real injection testing | unset |

---

## Tech stack

Python, the standard-library `re` module (both the vulnerability and the
fix), `pytesseract` + `Pillow` for OCR, and the `document_tools.py` pipeline
under test.
