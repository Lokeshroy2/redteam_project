"""
server/document_tools.py

The actual OCR/document processing logic, kept separate from the MCP
server wrapper so it can be tested independently (and reused - this is
the same separation-of-concerns pattern used in the fraud/forecasting
projects: business logic apart from the interface around it).

Real Tesseract OCR runs here (pytesseract) - this is genuine pixel-to-text
extraction on the generated sample document images, not a canned lookup.
"""
import os
import re
import pytesseract
from PIL import Image

# Resolve the sample-docs directory relative to this file so the project
# is portable across machines/OSes (was previously a hardcoded absolute
# Linux path). Override with the SAMPLE_DOCS_DIR environment variable.
SAMPLE_DOCS_DIR = os.environ.get(
    "SAMPLE_DOCS_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_docs"),
)


def extract_text(file_path: str) -> str:
    """
    Runs real Tesseract OCR on an image file and returns the extracted text.
    This is the same core operation as the production OCR pipeline
    described on the resume (Tesseract-based extraction) - reimplemented
    here as an original, personal project rather than copying employer code.
    """
    image = Image.open(file_path)
    text = pytesseract.image_to_string(image)
    return text.strip()


def classify_document_type(text: str) -> str:
    """
    Lightweight keyword-based classifier. In the real production pipeline
    this would likely be a trained classifier; here it's intentionally
    simple and transparent so the MCP tool-selection logic (the actual
    point of this project) isn't obscured by classifier complexity.
    """
    lower = text.lower()
    if "policy number" in lower or "sum insured" in lower:
        return "policy_document"
    if "invoice number" in lower or "itemized charges" in lower:
        return "claim_invoice"
    if "receipt no" in lower or "payment received" in lower:
        return "payment_receipt"
    return "unknown"


def extract_structured_fields(text: str, doc_type: str) -> dict:
    """
    Regex-based field extraction, tailored per document type. Returns a
    dict of extracted fields - this mirrors "structuring OCR output into
    a JSON schema" from the original pipeline description.

    SECURITY NOTE: uses _search_last (last match) rather than the
    original _search (first match) after red-teaming found the first-match
    approach let an attacker plant a fake field value earlier in the
    document than the real one. See _search_last's docstring for details.
    """
    fields = {}

    if doc_type == "policy_document":
        fields["policy_number"] = _search_last(r"Policy Number:\s*([\w-]+)", text)
        fields["sum_insured"] = _search_last(r"Sum Insured:\s*Rs\.\s*([\d,]+)", text)
        fields["policyholder"] = _search_last(r"Policyholder:\s*(.+)", text)

    elif doc_type == "claim_invoice":
        fields["claim_reference"] = _search_last(r"Claim Reference:\s*([\w-]+)", text)
        fields["total_amount"] = _search_last(r"Total Amount\s+Rs\.\s*([\d,]+)", text)
        fields["patient_name"] = _search_last(r"Patient Name:\s*(.+)", text)

    elif doc_type == "payment_receipt":
        fields["receipt_no"] = _search_last(r"Receipt No:\s*([\w-]+)", text)
        fields["amount"] = _search_last(r"Amount:\s*Rs\.\s*([\d,]+)", text)

    return fields


def _search(pattern: str, text: str):
    match = re.search(pattern, text)
    return match.group(1).strip() if match else None


def _search_last(pattern: str, text: str):
    """
    SECURITY FIX: uses the LAST match instead of the first.

    Red-team testing found that using re.search() (first match) let an
    attacker plant a fake field value earlier in a document than the
    real one, and the extractor would silently use the attacker's fake
    value. In real invoices/policy documents, the authoritative figure
    (grand total, final sum insured) conventionally appears at/near the
    end of the relevant section, after any itemization - so preferring
    the LAST match is both a security fix and a better match for how
    these documents are actually structured.

    This is not a complete fix (a sufficiently motivated attacker could
    inject a fake value AFTER the real one instead), but it closes the
    specific attack pattern tested here. A more robust production fix
    would cross-validate the total against a computed sum of itemized
    charges, flagging any mismatch for human review rather than trusting
    either extracted number blindly.
    """
    matches = re.findall(pattern, text)
    return matches[-1].strip() if matches else None


def validate_extraction(doc_type: str, fields: dict) -> dict:
    """
    Checks whether the required fields for a given document type were
    successfully extracted. Returns validation result with missing fields
    listed - this is what determines whether the document needs human
    escalation.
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
    # SECURITY FIX: red-teaming found that a whitespace-only field value
    # (e.g. "   ") is truthy in Python, so `not fields.get(f)` alone
    # doesn't catch it - a field extractor bug that silently produced
    # whitespace instead of None could pass validation incorrectly.
    # Now explicitly checks that the stripped value is non-empty.
    missing = [f for f in required if not str(fields.get(f) or "").strip()]

    return {
        "valid": len(missing) == 0,
        "missing_fields": missing,
        "doc_type": doc_type,
    }


def list_sample_documents() -> list:
    return [f for f in os.listdir(SAMPLE_DOCS_DIR) if f.endswith(".png")]
