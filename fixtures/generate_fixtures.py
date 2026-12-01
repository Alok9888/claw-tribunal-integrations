"""Generate deterministic multi-page PDF fixtures using PyMuPDF (fitz).

Run directly:
    python fixtures/generate_fixtures.py
"""

from __future__ import annotations

from pathlib import Path

import pymupdf as fitz

DEFAULT_OUTPUT_PATH = Path(__file__).resolve().parent / "sample_order.pdf"


def generate_sample_order_pdf(
    output_path: Path | None = None,
    *,
    num_pages: int = 3,
) -> Path:
    """Create a valid multi-page NCLT sample order PDF for offline sandbox & pytest runs."""
    target = Path(output_path) if output_path is not None else DEFAULT_OUTPUT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)

    doc = fitz.open()
    try:
        page1 = doc.new_page(width=595, height=842)
        page1.insert_text(
            (72, 72),
            "NATIONAL COMPANY LAW TRIBUNAL\n"
            "AMRAVATI BENCH AT MANGALAGIRI\n\n"
            "Case No: CP (IB)/123/9/AMR/2023\n"
            "Filing No: 2809101001232023\n"
            "Date of Order: 18-07-2024\n\n"
            "In the matter of:\n"
            "Apex Industrial Components Pvt. Ltd. ... Operational Creditor / Petitioner\n"
            "Versus\n"
            "Deccan Infra Projects Ltd. ... Corporate Debtor / Respondent\n\n"
            "ORDER\n"
            "1. This Company Petition has been filed under Section 9 of the Insolvency and\n"
            "Bankruptcy Code, 2016 seeking initiation of Corporate Insolvency Resolution Process.\n"
            "2. Learned Counsel for both parties appeared through video conference and submitted\n"
            "that settlement talks are under active consideration.\n",
            fontsize=11,
            fontname="helv",
        )

        for page_idx in range(2, num_pages + 1):
            page = doc.new_page(width=595, height=842)
            page.insert_text(
                (72, 72),
                f"CP (IB)/123/9/AMR/2023 — Order Continuation (Page {page_idx} of {num_pages})\n\n"
                f"Paragraph {page_idx + 1}. List the matter for further hearing and compliance report.\n"
                "Pronounced in open Court.\n\n"
                "Sd/- Judicial Member\n"
                "Sd/- Technical Member\n",
                fontsize=11,
                fontname="helv",
            )

        doc.save(str(target))
    finally:
        doc.close()

    return target


if __name__ == "__main__":
    generated = generate_sample_order_pdf()
    print(f"Generated fixture: {generated} ({generated.stat().st_size} bytes)")
