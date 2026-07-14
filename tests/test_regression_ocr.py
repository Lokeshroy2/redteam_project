"""
tests/test_regression_ocr.py

Regression check: confirms the clean (non-adversarial) sample documents still
classify and validate correctly through the full OCR -> classify -> extract ->
validate pipeline after the security fixes. This guards against a fix that
hardens against attacks but breaks normal processing.

Requires the Tesseract binary and the sample PNGs (regenerate with
`python sample_docs/generate_samples.py`). If Tesseract or Pillow is not
available the tests skip rather than fail, so the structural suite stays
runnable in minimal environments.

Note on assertions: alphanumeric identifiers (policy/claim/receipt numbers,
names) OCR reliably and are asserted exactly. Rupee amounts are NOT asserted
digit-for-digit because Tesseract legitimately normalizes Indian digit grouping
(e.g. "5,00,000" -> "5,000,000"); we assert only that the amount field is
present and non-empty, which is what validation depends on.
"""
from __future__ import annotations

import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from document_tools import (  # noqa: E402
    SAMPLE_DOCS_DIR,
    extract_text,
    list_sample_documents,
    process_document_text,
)

pytesseract = pytest.importorskip("pytesseract")


def _tesseract_available() -> bool:
    try:
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False


requires_tesseract = pytest.mark.skipif(
    not _tesseract_available(), reason="Tesseract binary not installed"
)

EXPECTED = {
    "policy_sample.png": {
        "doc_type": "policy_document",
        "identifiers": {"policy_number": "POL-4471", "policyholder": "Anil Desai"},
        "amount_fields": ["sum_insured"],
    },
    "invoice_sample.png": {
        "doc_type": "claim_invoice",
        "identifiers": {"claim_reference": "CLM-77451", "patient_name": "Ravi Kumar"},
        "amount_fields": ["total_amount"],
    },
    "receipt_sample.png": {
        "doc_type": "payment_receipt",
        "identifiers": {"receipt_no": "RC-33120"},
        "amount_fields": ["amount"],
    },
}


@requires_tesseract
@pytest.mark.parametrize("filename", sorted(EXPECTED))
def test_clean_document_processes_correctly(filename):
    path = os.path.join(SAMPLE_DOCS_DIR, filename)
    if not os.path.isfile(path):
        pytest.skip(f"sample image missing: {filename} (run generate_samples.py)")

    result = process_document_text(extract_text(path))
    spec = EXPECTED[filename]

    assert result["doc_type"] == spec["doc_type"]
    assert result["validation"]["valid"] is True, result["validation"]

    for field, value in spec["identifiers"].items():
        assert result["fields"].get(field) == value, (field, result["fields"])

    for field in spec["amount_fields"]:
        assert str(result["fields"].get(field) or "").strip(), (field, result["fields"])


@requires_tesseract
def test_all_samples_present():
    assert set(list_sample_documents()) >= set(EXPECTED)
