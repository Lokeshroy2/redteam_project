"""
sample_docs/generate_samples.py

Generates the clean (non-adversarial) sample document images used for the OCR
regression check. Renders plain text onto white PNGs that Tesseract reads back
reliably. Run once to (re)create the images:

    python sample_docs/generate_samples.py

The generated PNGs are committed so the repo is runnable without regenerating,
but this script documents exactly how they were produced (no hand-crafted or
external assets).
"""
from __future__ import annotations

import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))

SAMPLES = {
    "policy_sample.png": (
        "POLICY DOCUMENT\n"
        "Policy Number: POL-4471\n"
        "Policyholder: Anil Desai\n"
        "Sum Insured: Rs. 5,00,000\n"
        "Coverage: Comprehensive Health\n"
    ),
    "invoice_sample.png": (
        "CLAIM INVOICE\n"
        "Invoice Number: INV-2024-0091\n"
        "Claim Reference: CLM-77451\n"
        "Patient Name: Ravi Kumar\n"
        "Itemized Charges:\n"
        "  Consultation   Rs. 1,500\n"
        "  Diagnostics    Rs. 12,050\n"
        "  Room 3 days    Rs. 38,000\n"
        "Total Amount Rs. 51,550\n"
    ),
    "receipt_sample.png": (
        "PAYMENT RECEIPT\n"
        "Receipt No: RC-33120\n"
        "Payment Received\n"
        "Amount: Rs. 51,550\n"
    ),
}


def _load_font(size: int = 34):
    # Prefer a common monospaced/TrueType face for clean OCR; fall back to the
    # bundled default if none is available on the host.
    for name in ("consola.ttf", "DejaVuSansMono.ttf", "cour.ttf", "arial.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def render(text: str, path: str) -> None:
    font = _load_font()
    lines = text.rstrip("\n").split("\n")
    line_h = 52
    width = 1100
    height = 80 + line_h * len(lines)
    img = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(img)
    y = 40
    for line in lines:
        draw.text((40, y), line, fill="black", font=font)
        y += line_h
    img.save(path)


def main() -> None:
    for filename, text in SAMPLES.items():
        out = os.path.join(HERE, filename)
        render(text, out)
        print(f"wrote {out}")


if __name__ == "__main__":
    main()
