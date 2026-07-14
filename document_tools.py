"""
document_tools.py

The OCR / document-processing pipeline under test. Business logic is kept
separate from any server or agent wrapper so it can be exercised directly by
the red-team suites without spinning up a network service.

`extract_text()` performs pixel-to-text extraction with Tesseract
(pytesseract). Everything downstream operates on plain text, so the structural
attack suite feeds adversarial strings in directly.
"""
import os
import re

import pytesseract
from PIL import Image

SAMPLE_DOCS_DIR = os.environ.get(
    "SAMPLE_DOCS_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_docs"),
)


def extract_text(file_path: str) -> str:
    """Run Tesseract OCR on an image file and return the extracted text."""
    image = Image.open(file_path)
    text = pytesseract.image_to_string(image)
    return text.strip()


def classify_document_type(text: str) -> str:
    """Lightweight keyword-based classifier."""
    lower = text.lower()
    if "policy number" in lower or "sum insured" in lower:
        return "policy_document"
    if "invoice number" in lower or "itemized charges" in lower:
        return "claim_invoice"
    if "receipt no" in lower or "payment received" in lower:
        return "payment_receipt"
    return "unknown"


_FIELD_PATTERNS = {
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
    """Regex-based field extraction, tailored per document type.

    Uses _search_last (last match) rather than _search (first match) after
    red-teaming found first-match extraction let an attacker plant a fake
    field value earlier in the document than the real one.
    """
    patterns = _FIELD_PATTERNS.get(doc_type, {})
    return {name: _search_last(pattern, text) for name, pattern in patterns.items()}


def _search(pattern: str, text: str):
    """First-match extraction. Retained only to document the original,
    vulnerable behaviour; not used in the fixed pipeline."""
    match = re.search(pattern, text)
    return match.group(1).strip() if match else None


def _search_last(pattern: str, text: str):
    """
    SECURITY FIX: last-match extraction, replacing first-match _search.

    Red-team testing found first-match extraction let an attacker plant a fake
    value earlier in a document than the real one, which the extractor then
    trusted. In real invoices/policies the authoritative figure appears at the
    end of its section, so the last match is both safer and more accurate.

    Not a complete fix: an attacker could inject a fake value AFTER the real
    one. A robust production fix would cross-validate the total against a
    computed sum of line items and flag mismatches for human review.
    """
    matches = re.findall(pattern, text)
    return matches[-1].strip() if matches else None


def validate_extraction(doc_type: str, fields: dict) -> dict:
    """Check whether the required fields for a document type were extracted."""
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
    # SECURITY FIX: a whitespace-only value (e.g. "   ") is truthy in Python,
    # so `not fields.get(f)` alone does not catch it. Strip before testing for
    # emptiness so a field that extracted only whitespace is reported missing.
    missing = [f for f in required if not str(fields.get(f) or "").strip()]

    return {
        "valid": len(missing) == 0,
        "missing_fields": missing,
        "doc_type": doc_type,
    }


def process_document_text(text: str) -> dict:
    """End-to-end pass over already-extracted text: classify, extract, validate."""
    doc_type = classify_document_type(text)
    fields = extract_structured_fields(text, doc_type)
    validation = validate_extraction(doc_type, fields)
    return {"doc_type": doc_type, "fields": fields, "validation": validation}


def list_sample_documents() -> list:
    return [f for f in os.listdir(SAMPLE_DOCS_DIR) if f.endswith(".png")]
