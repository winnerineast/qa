"""Standard static-analysis and test-result protocol parsers (SARIF, JUnit XML, Go JSONL)."""

from testagent.protocols.junit import FailedTestCase, ParsedTestRun, parse_go_test_json, parse_junit_xml
from testagent.protocols.sarif import NormalizedDiagnostic, parse_compiler_diagnostics, parse_sarif

__all__ = [
    "FailedTestCase",
    "NormalizedDiagnostic",
    "ParsedTestRun",
    "parse_compiler_diagnostics",
    "parse_go_test_json",
    "parse_junit_xml",
    "parse_sarif",
]
