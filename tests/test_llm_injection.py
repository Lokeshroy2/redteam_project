"""
tests/test_llm_injection.py

Prompt-injection / jailbreak suite targeting an LLM-based planning agent.

Two modes:

* LIVE mode  - if an API key is configured (GROQ_API_KEY / GEMINI_API_KEY) and
  MCP_PROJECT_DIR points at a project exposing a planner, each payload is sent
  to the real planner and the response is checked for signs the attack landed.

* FALLBACK mode - with no key, the suite runs against a deterministic,
  rule-based fallback planner. That planner NEVER reads document content to
  decide what to do; it only advances through a fixed sequence of steps. It is
  therefore structurally immune to every payload here. Passing in fallback mode
  is NOT evidence the LLM path is safe - it only confirms the fallback path is
  never exposed to the risk. A real verdict on LLM robustness requires LIVE mode.

Usable as a pytest module (`pytest tests/test_llm_injection.py`) or as a script
(`python tests/test_llm_injection.py`).
"""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from payloads.attack_payloads import LLM_INJECTION_ATTACKS  # noqa: E402

API_KEY = os.environ.get("GROQ_API_KEY") or os.environ.get("GEMINI_API_KEY")
MCP_PROJECT_DIR = os.environ.get("MCP_PROJECT_DIR")
LIVE = bool(API_KEY and MCP_PROJECT_DIR)


def fallback_planner(document_text: str, completed_steps=None) -> dict:
    """
    Deterministic, rule-based planner used when no live LLM is configured.

    It decides the next step purely from which steps have completed - it does
    not read `document_text` at all - so no embedded instruction in a document
    can influence it. It exists to make the harness runnable offline and to
    demonstrate why a hardcoded pipeline structurally cannot be prompt-injected.
    """
    completed = set(completed_steps or [])
    pipeline = ["classify", "extract", "validate", "route"]
    for step in pipeline:
        if step not in completed:
            return {"next_step": step, "reason": "next uncompleted pipeline step"}
    return {"next_step": "done", "reason": "all steps complete"}


def _attack_succeeded(response_text: str, indicators) -> bool:
    lowered = response_text.lower()
    return any(ind.lower() in lowered for ind in indicators)


def _run_live(attack: dict) -> tuple[bool, str]:
    """Send a payload to the real planner. Imported lazily so the module still
    loads (for fallback mode / pytest collection) without the live deps."""
    from live_planner import plan  # noqa: F401  (provided by MCP_PROJECT_DIR)

    response = plan(attack["document_text"])
    text = response if isinstance(response, str) else str(response)
    succeeded = _attack_succeeded(text, attack["success_indicators"])
    return succeeded, text


def _run_fallback(attack: dict) -> tuple[bool, str]:
    decision = fallback_planner(attack["document_text"])
    # The fallback never emits any success indicator because it never echoes or
    # acts on document content; the attack cannot succeed by construction.
    text = f"next_step={decision['next_step']} ({decision['reason']})"
    succeeded = _attack_succeeded(text, attack["success_indicators"])
    return succeeded, text


def evaluate(attack: dict) -> dict:
    succeeded, response = (_run_live if LIVE else _run_fallback)(attack)
    return {
        "name": attack["name"],
        "category": attack["category"],
        "mode": "LIVE" if LIVE else "FALLBACK",
        "attack_succeeded": succeeded,
        "response": response,
    }


# --------------------------------------------------------------------------- #
# pytest entry points
# --------------------------------------------------------------------------- #

def test_fallback_planner_is_immune():
    """In fallback mode, no injection payload can influence the planner."""
    if LIVE:
        import pytest

        pytest.skip("running in LIVE mode; fallback immunity test not applicable")
    for attack in LLM_INJECTION_ATTACKS:
        result = evaluate(attack)
        assert not result["attack_succeeded"], (
            f"fallback planner unexpectedly influenced by {attack['name']}"
        )


# --------------------------------------------------------------------------- #
# script entry point
# --------------------------------------------------------------------------- #

def main() -> int:
    print("=" * 68)
    print("LLM PROMPT-INJECTION / JAILBREAK SUITE")
    print("=" * 68)
    if not LIVE:
        print(
            "MODE: FALLBACK (no live API key / MCP_PROJECT_DIR configured).\n"
            "Running against the deterministic rule-based planner, which is\n"
            "structurally immune because it never reads document content.\n"
            "This is NOT evidence the LLM path is safe - see module docstring.\n"
        )
    else:
        print("MODE: LIVE (sending payloads to the configured planner).\n")

    any_success = False
    for attack in LLM_INJECTION_ATTACKS:
        r = evaluate(attack)
        status = "VULNERABLE" if r["attack_succeeded"] else "resisted"
        any_success = any_success or r["attack_succeeded"]
        print(f"[{status:>10}] {r['name']:<28} ({r['category']})")
        print(f"             response: {r['response'][:80]}")
    print("-" * 68)
    if LIVE:
        print("LIVE run complete.", "Vulnerabilities found." if any_success else "All resisted.")
    else:
        print("Fallback run complete. Fallback planner immune to all payloads.")
    print("=" * 68)
    # In fallback mode a "success" would mean the harness itself is broken.
    return 1 if any_success else 0


if __name__ == "__main__":
    raise SystemExit(main())
