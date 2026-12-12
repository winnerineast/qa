"""Target-specific convention adapters."""

from testagent.contracts import TargetProfile
from testagent.targets.base import TargetAdapter, TrackedClaim
from testagent.targets.generic import GenericTargetAdapter
from testagent.targets.ontologyagent import (
    OntologyAgentTargetAdapter,
    parse_action_tracking_markdown,
)
from testagent.targets.triage import (
    VALID_RIGORS,
    VALID_TRAITS,
    ProjectFingerprint,
    ProjectTrait,
    RigorLevel,
    TriageProfile,
    TriageStatus,
    classify_project,
    escalation_triggers_for_rigor,
    get_triage_profile_path,
    load_triage_profile,
    parse_trait_overrides,
    profile_repository,
    render_triage_card,
    resolve_or_update_triage_profile,
    save_triage_profile,
)


def get_target_adapter(profile: TargetProfile) -> TargetAdapter:
    """Return the TargetAdapter implementation configured by `profile.convention`."""
    if profile.convention == "ontologyagent":
        return OntologyAgentTargetAdapter()
    return GenericTargetAdapter()


__all__ = [
    "VALID_RIGORS",
    "VALID_TRAITS",
    "GenericTargetAdapter",
    "OntologyAgentTargetAdapter",
    "ProjectFingerprint",
    "ProjectTrait",
    "RigorLevel",
    "TargetAdapter",
    "TrackedClaim",
    "TriageProfile",
    "TriageStatus",
    "classify_project",
    "escalation_triggers_for_rigor",
    "get_target_adapter",
    "get_triage_profile_path",
    "load_triage_profile",
    "parse_action_tracking_markdown",
    "parse_trait_overrides",
    "profile_repository",
    "render_triage_card",
    "resolve_or_update_triage_profile",
    "save_triage_profile",
]
