"""Probe registry and exports."""

from testagent.probes.adversarial_compare import (
    AdversarialComparisonResult,
    AdversarialVerdictCode,
    CandidateArtifact,
    run_side_by_side_comparison,
)
from testagent.probes.agent_explorer import AgentExplorerProbe
from testagent.probes.arch_advisor import ArchAdvisorProbe
from testagent.probes.arch_audit import ArchAuditProbe
from testagent.probes.base import Probe, ProbeContext, ProbeOutcome, ProbeStatus, make_fingerprint
from testagent.probes.claim_verifier import ClaimVerifierProbe
from testagent.probes.guardrails import GuardrailsProbe
from testagent.probes.llm_review import LlmReviewProbe
from testagent.probes.static_lint import StaticLintProbe
from testagent.probes.test_gap import TestGapProbe
from testagent.probes.test_suite import TestSuiteProbe
from testagent.probes.ui_smoke import UiSmokeProbe
from testagent.probes.ui_user_sim import UiUserSimProbe
from testagent.probes.ui_vision import UiVisionProbe

PROBE_REGISTRY: dict[str, Probe] = {
    "test_suite": TestSuiteProbe(),
    "static_lint": StaticLintProbe(),
    "guardrails": GuardrailsProbe(),
    "claim_verifier": ClaimVerifierProbe(),
    "llm_review": LlmReviewProbe(),
    "test_gap": TestGapProbe(),
    "agent_explorer": AgentExplorerProbe(),
    "ui_smoke": UiSmokeProbe(),
    "ui_user_sim": UiUserSimProbe(),
    "ui_vision": UiVisionProbe(),
    "arch_audit": ArchAuditProbe(),
    "arch_advisor": ArchAdvisorProbe(),
}

__all__ = [
    "AdversarialComparisonResult",
    "AdversarialVerdictCode",
    "AgentExplorerProbe",
    "ArchAdvisorProbe",
    "ArchAuditProbe",
    "CandidateArtifact",
    "ClaimVerifierProbe",
    "GuardrailsProbe",
    "LlmReviewProbe",
    "PROBE_REGISTRY",
    "Probe",
    "ProbeContext",
    "ProbeOutcome",
    "ProbeStatus",
    "StaticLintProbe",
    "TestGapProbe",
    "TestSuiteProbe",
    "UiSmokeProbe",
    "UiUserSimProbe",
    "UiVisionProbe",
    "make_fingerprint",
    "run_side_by_side_comparison",
]
