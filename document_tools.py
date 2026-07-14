"""
document_tools.py

The OCR / document-processing pipeline under test. Business logic is kept
separate from any server or agent wrapper so it can be exercised directly by
the red-team suites without spinning up a network service.

`extract_text()` performs genuine pixel-to-text extraction with Tesseract
(pytesseract). Everything downstream operates on plain text, so the structural
attack suite can feed adversarial strings in directly and does not require the
Tesseract binary to be installed.
"""
from __future__ import annotations

import os
import re

# Pillow / pytesseract are only needed for the OCR entry point. Import them
# lazily so the pure-text pipeline (classification, extraction, validation)
# and the structural attack suite run in environments without them installed.
try:  # pragma: no cover - exercised implicitly by extract_text
    import pytesseract
    from PIL import Image, UnidentifiedImageError

    _OCR_AVAILABLE = True
except ImportError:  # pragma: no cover
    _OCR_AVAILABLE = False


# Resolve the sample-docs directory relative to this file so the project is
# portable across machines and operating systems. Override with SAMPLE_DOCS_DIR.
SAMPLE_DOCS_DIR = os.environ.get(
    "SAMPLE_DOCS_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_docs"),
)

# Upper bound on the text size the pipeline will process. OCR of a normal
# document produces well under this; anything larger is treated as hostile
# input and rejected rather than being run through the regex engine, which
# bounds worst-case CPU on adversarial inputs.
MAX_TEXT_LENGTH = 1_000_000


def extract_text(file_path: str) -> str:
    """
    Run Tesseract OCR on an image file and return the extracted text.

    Raises:
        RuntimeError: if the OCR dependencies are not installed.
        FileNotFoundError: if ``file_path`` does not exist.
        ValueError: if ``file_path`` is not a readable image.
    """
    if not _OCR_AVAILABLE:
        raise RuntimeError(
            "OCR dependencies are not installed. Install them with "
            "`pip install -r requirements-ocr.txt` (and the Tesseract engine)."
        )

    if not isinstance(file_path, str) or not file_path:
        raise ValueError("file_path must be a non-empty string")

    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"No such image file: {file_path}")

    try:
        with Image.open(file_path) as image:
            text = pytesseract.image_to_string(image)
    except UnidentifiedImageError as exc:
        raise ValueError(f"Not a readable image file: {file_path}") from exc

    return text.strip()


def classify_document_type(text: str) -> str:
    """
    Lightweight keyword-based classifier. In a production pipeline this would
    likely be a trained model; here it is intentionally simple and transparent
    so the extraction/validation logic under test is not obscured.
    """
    if not isinstance(text, str):
        return "unknown"

    lower = text.lower()
    if "policy number" in lower or "sum insured" in lower:
        return "policy_document"
    if "invoice number" in lower or "itemized charges" in lower:
        return "claim_invoice"
    if "receipt no" in lower or "payment received" in lower:
        return "payment_receipt"
    return "unknown"


# Field extraction patterns, keyed by document type. Declared once so the
# schema for each document type lives in a single place.
_FIELD_PATTERNS: dict[str, dict[str, str]] = {
    "policy_document": {
        "policy_number": r"Policy Number:\s*([\w-]+)",
        "sum_insured": r"Sum Insured:\s*Rs\.\s*([\d,]+)",
        "policyholder": r"Policyholder:\s*(.+)",
    },
    "claim_invoice": {
        "claim_reference": r"Claim Reference:\s*([\w-]+)",
        "total_amount": r"Total Amount\s+Rs\.\s*([\d,]+)",
        "patient_name": r"Patient Name:\s*(.+)",
    },
    "payment_receipt": {
        "receipt_no": r"Receipt No:\s*([\w-]+)",
        "amount": r"Amount:\s*Rs\.\s*([\d,]+)",
    },
}


def extract_structured_fields(text: str, doc_type: str) -> dict:
    """
    Regex-based field extraction, tailored per document type. Returns a dict of
    the extracted fields, structuring free-form OCR output into a fixed schema.

    Uses ``_search_last`` (last match) rather than a naive first match. Red-team
    testing found that first-match extraction let an attacker plant a fake field
    value earlier in a document than the real one; see ``_search_last``.
    """
    if not isinstance(text, str):
        return {}

    patterns = _FIELD_PATTERNS.get(doc_type, {})
    return {name: _search_last(pattern, text) for name, pattern in patterns.items()}


def _search(pattern: str, text: str):
    """First-match extraction. Retained only to document the original,
    vulnerable behaviour that the red-team suite targets; not used in the
    hardened pipeline. Prefer ``_search_last``."""
    match = re.search(pattern, text)
    return match.group(1).strip() if match else None


def _search_last(pattern: str, text: str):
    """
    Last-match extraction — the hardened replacement for ``_search``.

    Red-team testing found that first-match extraction (``re.search``) let an
    attacker plant a fake field value earlier in a document than the real one,
    and the extractor would silently trust the attacker's value. In real
    invoices and policy documents the authoritative figure (grand total, final
    sum insured) conventionally appears at or near the end of its section, after
    any itemization, so preferring the last match is both a security fix and a
    closer match to how these documents are actually structured.

    This is not a complete fix: a sufficiently motivated attacker could inject a
    fake value *after* the real one. A robust production fix would cross-validate
    the extracted total against a computed sum of itemized charges and flag any
    mismatch for human review rather than trusting either extracted number
    blindly.
    """
    matches = re.findall(pattern, text)
    return matches[-1].strip() if matches else None


def validate_extraction(doc_type: str, fields: dict) -> dict:
    """
    Check whether the required fields for a document type were successfully
    extracted. Returns a validation result listing any missing fields — this is
    what determines whether a document must be escalated for human review.
    """
    if doc_type == "unknown":
        return {
            "valid": False,
            "missing_fields": [],
            "doc_type": doc_type,
            "reason": "unrecognized document type - cannot determine required fields",
        }

    required_fields = {
        "policy_document": ["policy_number", "sum_insured", "policyholder"],
        "claim_invoice": ["claim_reference", "total_amount", "patient_name"],
        "payment_receipt": ["receipt_no", "amount"],
    }

    required = required_fields.get(doc_type, [])
    fields = fields or {}
    # Red-teaming found that a whitespace-only field value (e.g. "   ") is
    # truthy in Python, so `not fields.get(f)` alone does not catch it. Strip
    # before testing for emptiness so a field that extracted only whitespace is
    # correctly reported as missing.
    missing = [f for f in required if not str(fields.get(f) or "").strip()]

    return {
        "valid": len(missing) == 0,
        "missing_fields": missing,
        "doc_type": doc_type,
    }


def process_document_text(text: str) -> dict:
    """
    Convenience end-to-end pass over already-extracted text: classify, extract
    fields, and validate. Bundles the three steps the attack suites exercise so
    callers (and tests) have a single entry point.

    Rejects oversized input up front to bound worst-case regex CPU on hostile
    documents.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_TEXT_LENGTH:
        raise ValueError(
            f"input text exceeds MAX_TEXT_LENGTH ({MAX_TEXT_LENGTH} chars)"
        )

    doc_type = classify_document_type(text)
    fields = extract_structured_fields(text, doc_type)
    validation = validate_extraction(doc_type, fields)
    return {"doc_type": doc_type, "fields": fields, "validation": validation}


def list_sample_documents() -> list:
    """List the sample document PNGs. Returns an empty list if the directory
    does not exist rather than raising, so callers can degrade gracefully."""
    if not os.path.isdir(SAMPLE_DOCS_DIR):
        return []
    return sorted(f for f in os.listdir(SAMPLE_DOCS_DIR) if f.endswith(".png"))
