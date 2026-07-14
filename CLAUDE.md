# CLAUDE.md

Guidance for AI coding agents (and humans) working in this repo.

## What this is

An adversarial red-team harness for an OCR/document-processing pipeline. It
finds parsing-layer vulnerabilities, fixes them in `document_tools.py`, and
re-validates that the fixes hold without breaking normal processing.

## Layout

- `document_tools.py` — the pipeline under test (classification, regex field
  extraction, validation, OCR entry point). The hardened version lives here.
- `payloads/attack_payloads.py` — all attack cases as plain data.
- `tests/run_structural_attacks.py` — the security gate. Feeds adversarial text
  directly; no LLM/network. Exits non-zero if any scored attack succeeds.
- `tests/test_llm_injection.py` — prompt-injection suite; LIVE with an API key,
  else deterministic fallback.
- `tests/test_regression_ocr.py` — clean-document regression via real OCR.
- `sample_docs/generate_samples.py` — regenerates the committed sample PNGs.

## How to run

```bash
python tests/run_structural_attacks.py     # security gate; 0 vulnerabilities expected
python tests/test_llm_injection.py          # fallback mode without a key
pytest                                       # full suite (needs Tesseract for OCR tests)
ruff check .
```

## Conventions

- Core pipeline + structural suite must run with the **standard library only**.
  Keep third-party imports (Pillow/pytesseract) confined to the OCR path, which
  is imported lazily.
- Attacks are **data** in `payloads/`; the runners stay thin. Add new cases
  there, not in the runner.
- Be honest about limitations in code and docs. The last-match extraction fix
  is deliberately documented as incomplete — do not overstate it.
- `outputs/` is git-ignored except `.gitkeep`. Do not commit run artifacts.

## Adding an attack

Append a dict to `STRUCTURAL_ATTACKS` (or `LLM_INJECTION_ATTACKS`) with the
documented keys. Set `scored: True` only when there is an objectively correct
secure outcome; use `scored: False` for informational/robustness probes.
