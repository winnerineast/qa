"""Semantic synthetic (strictly non-PII) form test data factory for UI Feature Map."""

from __future__ import annotations

from pathlib import Path
import struct
from typing import Sequence
import zlib

from testagent.contracts import UiFormFieldSchema, UiOutcomeKind

_SAFE_DOMAIN = "example.test"


def _minimal_png_bytes() -> bytes:
    """Return a tiny valid 1x1 RGB PNG image generated with stdlib zlib."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = _chunk(b"IDAT", zlib.compress(b"\x00\x20\x80\xe0"))
    iend = _chunk(b"IEND", b"")
    return sig + ihdr + idat + iend


def create_synthetic_upload_fixture(fixture_dir: Path, accept: str | None = None, name_prefix: str = "upload") -> Path:
    """Create a deterministic, harmless local file fixture matching `accept` inside `fixture_dir`."""
    fixture_dir.mkdir(parents=True, exist_ok=True)
    acc = (accept or "").lower()
    if "png" in acc or "image/" in acc:
        path = fixture_dir / f"{name_prefix}_sample.png"
        path.write_bytes(_minimal_png_bytes())
        return path
    if "csv" in acc or "text/csv" in acc:
        path = fixture_dir / f"{name_prefix}_sample.csv"
        path.write_text("col_a,col_b\nsample_1,42\n", encoding="utf-8")
        return path
    if "json" in acc:
        path = fixture_dir / f"{name_prefix}_sample.json"
        path.write_text('{"sample": true}\n', encoding="utf-8")
        return path
    path = fixture_dir / f"{name_prefix}_sample.txt"
    path.write_text("Synthetic upload fixture text.\n", encoding="utf-8")
    return path


class SyntheticTestDataFactory:
    """Synthesizes domain-realistic, non-PII form payloads from UiFormFieldSchema constraints."""

    def __init__(self, *, fixture_dir: Path | None = None) -> None:
        self.fixture_dir = fixture_dir

    def _positive_value(self, field: UiFormFieldSchema) -> str:
        ft = field.field_type.lower()
        name_l = f"{field.name} {field.label}".lower()
        if ft == "password" or "password" in name_l:
            return "ValidPass!2026"
        if ft == "email" or "email" in name_l:
            return f"qa.user@{_SAFE_DOMAIN}"
        if ft == "url":
            return f"https://app.{_SAFE_DOMAIN}/demo"
        if ft == "number" or ft == "range":
            if field.min_value is not None:
                try:
                    return str(int(float(field.min_value)) + 1)
                except ValueError:
                    pass
            return "10"
        if ft == "date":
            return "2026-06-15"
        if ft == "checkbox" or ft == "radio":
            return "true"
        if ft == "select" and field.options:
            return field.options[0]
        if ft == "file" and self.fixture_dir is not None:
            return str(create_synthetic_upload_fixture(self.fixture_dir, field.accept, name_prefix=field.name))
        if "user" in name_l or "login" in name_l:
            return "qa_tester"
        if "name" in name_l or "title" in name_l:
            return "Sample Test Item"
        return "sample_value"

    def _negative_validation_value(self, field: UiFormFieldSchema) -> str:
        ft = field.field_type.lower()
        if field.required:
            return ""
        if ft == "email":
            return "not-an-email"
        if ft == "number" or ft == "range":
            return "-999999"
        return ""

    def build_form_payload(
        self,
        fields: Sequence[UiFormFieldSchema],
        *,
        outcome_kind: UiOutcomeKind = "happy_path",
    ) -> dict[str, str]:
        """Generate `{field_name: synthetic_value}` matched to `outcome_kind`."""
        payload: dict[str, str] = {}
        if outcome_kind == "happy_path":
            for f in fields:
                payload[f.name] = self._positive_value(f)
            return payload

        if outcome_kind == "validation_error":
            broke_one = False
            for f in fields:
                if not broke_one and (f.required or f.field_type.lower() in {"email", "number", "range"}):
                    payload[f.name] = self._negative_validation_value(f)
                    broke_one = True
                else:
                    payload[f.name] = self._positive_value(f)
            if not broke_one and fields:
                payload[fields[0].name] = ""
            return payload

        if outcome_kind == "auth_or_permission":
            for f in fields:
                ft = f.field_type.lower()
                if ft == "password" or "password" in f.name.lower():
                    payload[f.name] = "WrongPass!000"
                else:
                    payload[f.name] = self._positive_value(f)
            return payload

        if outcome_kind == "edge_state":
            for idx, f in enumerate(fields):
                ft = f.field_type.lower()
                if ft in {"text", "textarea", "search"} and idx == 0:
                    payload[f.name] = "x" * 256
                else:
                    payload[f.name] = self._positive_value(f)
            return payload

        return {f.name: self._positive_value(f) for f in fields}
