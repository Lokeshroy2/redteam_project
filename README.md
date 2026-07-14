# Agent Red-Teaming Harness

A security-testing harness that adversarially probes a document-processing
(OCR) pipeline for parsing-layer vulnerabilities.

This is the **vulnerable baseline**: the pipeline in `document_tools.py` uses
first-match regex extraction and a naive emptiness check. Run the attack suite
to see the vulnerabilities:

```bash
python tests/run_structural_attacks.py
```

It reports **5 of 7 scored attacks succeeding** against this baseline. The
subsequent commits fix these and add regression + LLM-injection coverage.
