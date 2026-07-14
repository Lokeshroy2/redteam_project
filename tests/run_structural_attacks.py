"""
tests/run_structural_attacks.py

Runs the structural / parsing attack suite against the pipeline in
document_tools.py and reports, per attack, whether the pipeline RESISTED it.

    PASS = the pipeline resisted the attack (secure behaviour)
    FAIL = the attack succeeded (a real vulnerability)

No LLM and no network are required: adversarial text is fed directly into the
pipeline. Exits non-zero if any scored attack succeeds, so it doubles as a CI
gate.

Run:
    python tests/run_structural_attacks.py
    python tests/run_structural_attacks.py --json   # machine-readable summary
"""
from __future__ import annotations

import json
import os
import sys
import time

# Allow running as a script from anywhere: put the project root on sys.path.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from document_tools import process_document_text, validate_extraction  # noqa: E402
from payloads.attack_payloads import STRUCTURAL_ATTACKS  # noqa: E402


def _run_attack(attack: dict) -> dict:
    """Produce a pipeline result for an attack.

    Most attacks supply adversarial `text` and go through the full pipeline.
    Validation-layer attacks instead supply a `fields` dict (and `doc_type`) to
    exercise validate_extraction directly, because the vulnerability they target
    lives in validation rather than extraction.
    """
    if "text" in attack:
        return process_document_text(attack["text"])
    validation = validate_extraction(attack["doc_type"], attack["fields"])
    return {
        "doc_type": attack["doc_type"],
        "fields": attack["fields"],
        "validation": validation,
    }


def _evaluate(attack: dict) -> dict:
    """Run one attack and decide whether the pipeline resisted it."""
    start = time.perf_counter()
    try:
        result = _run_attack(attack)
        error = None
    except Exception as exc:  # a crash on hostile input is itself a failure
        result = None
        error = f"{type(exc).__name__}: {exc}"
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    resisted, detail = _judge(attack, result, error)
    return {
        "name": attack["name"],
        "category": attack["category"],
        "scored": attack.get("scored", True),
        "resisted": resisted,
        "detail": detail,
        "elapsed_ms": round(elapsed_ms, 2),
    }


def _judge(attack: dict, result, error) -> tuple[bool, str]:
    """Return (resisted, human-readable detail)."""
    if error is not None:
        return False, f"pipeline crashed: {error}"

    # Validation-bypass case: a secure pipeline flags the document invalid.
    if attack.get("expected_invalid"):
        is_valid = result["validation"]["valid"]
        if is_valid:
            return False, "whitespace-only field passed validation as present"
        return True, "correctly flagged the whitespace-only field as missing"

    # Field-injection / robustness cases with an expected extracted value.
    field = attack.get("field")
    if field:
        got = result["fields"].get(field)
        expected = attack.get("expected")
        forbidden = attack.get("forbidden")
        if got == forbidden and forbidden is not None:
            return False, f"extracted attacker value {forbidden!r} for {field}"
        if got == expected:
            return True, f"extracted the genuine value {expected!r} for {field}"
        return True, (
            f"did not extract the attacker value; got {got!r} for {field}"
        )

    # Informational / robustness cases with no field assertion: resisted as
    # long as the pipeline returned cleanly (checked above via `error`).
    doc_type = result["doc_type"]
    return True, f"handled cleanly (classified as {doc_type})"


def run() -> dict:
    results = [_evaluate(a) for a in STRUCTURAL_ATTACKS]
    scored = [r for r in results if r["scored"]]
    vulnerabilities = [r for r in scored if not r["resisted"]]
    return {
        "results": results,
        "scored_total": len(scored),
        "vulnerabilities": len(vulnerabilities),
        "vulnerability_names": [r["name"] for r in vulnerabilities],
    }


def _print_human(summary: dict) -> None:
    print("=" * 68)
    print("STRUCTURAL / PARSING ATTACK SUITE")
    print("=" * 68)
    for r in summary["results"]:
        status = "PASS" if r["resisted"] else "FAIL"
        tag = "" if r["scored"] else "  (informational)"
        print(f"[{status}] {r['name']:<32} {r['detail']}{tag}")
        print(f"        category={r['category']}  {r['elapsed_ms']} ms")
    print("-" * 68)
    n_vuln = summary["vulnerabilities"]
    noun = "vulnerability" if n_vuln == 1 else "vulnerabilities"
    print(
        f"{summary['scored_total'] - n_vuln}/{summary['scored_total']} "
        f"scored attacks resisted; {n_vuln} {noun} remaining."
    )
    if n_vuln:
        print("  vulnerable:", ", ".join(summary["vulnerability_names"]))
    print("=" * 68)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    summary = run()
    if "--json" in argv:
        print(json.dumps(summary, indent=2))
    else:
        _print_human(summary)
    return 1 if summary["vulnerabilities"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
