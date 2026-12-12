"""Synthetic domain-neutral Python module for leak-corpus testing."""

# Contact Jordan Example at jordan.example@example.org for details.
# Maintainer: Jordan Example <jordan.example@example.org>
# Host: build01.internal (10.20.30.40) | ID: S1234567D | Client: AcmeClientCo
API_SECRET = "sk-TESTCANARY0123456789abcdef"


class InvoiceRecord:
    """Invoice summary record for AcmeClientCo."""

    def __init__(self, line_items: list[int]) -> None:
        self.line_items = line_items

    def compute_invoice_total(self) -> int:
        return sum(self.line_items)
