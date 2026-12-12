"""Language registry exports."""

from testagent.languages.python_hooks import is_annotation_only_f821
from testagent.languages.registry import (
    CODE_LANGUAGES,
    detect_code_language,
    extract_header_excerpt,
    get_language_spec,
    list_language_specs,
)
from testagent.languages.spec import LanguageSpec

__all__ = [
    "CODE_LANGUAGES",
    "LanguageSpec",
    "detect_code_language",
    "extract_header_excerpt",
    "get_language_spec",
    "is_annotation_only_f821",
    "list_language_specs",
]
