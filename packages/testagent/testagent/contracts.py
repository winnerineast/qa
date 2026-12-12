"""Core Pydantic contracts, enums, and domain exceptions for TestAgent."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import IntEnum
import ipaddress
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class Tier(IntEnum):
    """Privacy and compute hierarchy tiers (lowest = most local/trusted)."""

    T0_LOCAL = 0
    T1_TRUSTED_HOST = 1
    T2_ENTERPRISE = 2
    T3_PUBLIC = 3


def parse_tier(value: Tier | int | str) -> Tier:
    """Parse a Tier from enum, int, or exact tier name."""
    if isinstance(value, Tier):
        return value
    if isinstance(value, bool):
        raise ValueError(f"Invalid tier value: {value!r}")
    if isinstance(value, int):
        return Tier(value)
    if isinstance(value, str):
        key = value.strip()
        if key in Tier.__members__:
            return Tier[key]
        raise ValueError(f"Unknown tier name: {value!r}")
    raise ValueError(f"Invalid tier value: {value!r}")


Role = Literal["triage", "review", "judge", "author", "explore", "coder"]
Level = Literal["raw", "pseudonymized", "masked", "abstracted", "metadata_only", "deny", "full"]
DriverKind = Literal["ollama", "openai_compat", "agent_cli", "gh_models", "mock"]
CliKind = Literal["claude", "codex", "agy"]
FindingStatus = Literal["proven", "corroborated", "unconfirmed"]
FindingCategory = Literal[
    "bug",
    "test_failure",
    "regression",
    "security",
    "rule_violation",
    "claim_mismatch",
    "test_gap",
    "flaky",
    "perf",
    "ui_defect",
    "architecture",
]
Severity = Literal["critical", "high", "medium", "low", "info"]
LifecycleState = Literal["new", "reported", "fix_claimed", "verified_fixed", "regressed", "wont_fix"]
UiOutcomeKind = Literal["happy_path", "cancel_back", "validation_error", "auth_or_permission", "edge_state"]
UiEdgeStatus = Literal["verified", "failed", "untested", "regressed"]
UiWaitUntil = Literal["networkidle", "load", "domcontentloaded"]
UiVisionRubric = Literal["defects", "craft", "both"]


def is_loopback_host(url_or_host: str) -> bool:
    """Return True strictly when a URL or hostname points to loopback (`127.0.0.1`, `localhost`, `::1`)."""
    parsed = urlparse(url_or_host if "://" in url_or_host else f"http://{url_or_host}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_private_or_loopback_host(url_or_host: str) -> bool:
    """Return True if a URL/hostname points to loopback, RFC1918 private IP, or .local."""
    if is_loopback_host(url_or_host):
        return True
    parsed = urlparse(url_or_host if "://" in url_or_host else f"http://{url_or_host}")
    host = (parsed.hostname or "").strip().lower()
    if host.endswith(".local"):
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


class ModelGatewayError(RuntimeError):
    """Structured error raised by drivers and router (never contains secrets or prompts)."""

    def __init__(
        self,
        message: str,
        *,
        endpoint_id: str,
        error_kind: str = "provider_error",
        retryable: bool = False,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.endpoint_id = endpoint_id
        self.error_kind = error_kind
        self.retryable = retryable
        self.status_code = status_code


class EgressDenied(RuntimeError):
    """Raised when sending data to an endpoint violates the permission matrix or ceiling."""


class PolicySkip(RuntimeError):
    """Raised when no configured endpoint can legally serve a task under policy."""


class AuditBlocked(RuntimeError):
    """Raised by the pre-egress auditor when forbidden content is detected."""

    def __init__(self, category: str, count: int, message: str = "") -> None:
        super().__init__(message or f"Audit blocked egress: category={category} count={count}")
        self.category = category
        self.count = count


class BudgetExceeded(RuntimeError):
    """Raised when a tier call, token, session, or wall-time budget is exhausted."""


class UnresolvedTokens(RuntimeError):
    """Raised when rehydration encounters unknown or leftover pseudonym tokens."""

    def __init__(self, tokens: list[str]) -> None:
        super().__init__(f"Unresolved tokens during rehydration: {sorted(set(tokens))}")
        self.tokens = sorted(set(tokens))


class PresidioUnavailable(RuntimeError):
    """Raised when Presidio/spaCy fails to initialize (fail-closed guard)."""


class ModelEndpoint(BaseModel):
    """Declarative model endpoint descriptor."""

    model_config = ConfigDict(extra="forbid")

    id: str
    tier: Tier
    driver: DriverKind
    model: str = ""
    base_url: str = ""
    cli: CliKind | None = None
    api_key_ref: str | None = None
    digest: str | None = None
    roles: list[Role]
    family: str
    enabled: bool = True
    timeout_s: float = 120.0
    backups: list[str] = Field(default_factory=list)

    @field_validator("tier", mode="before")
    @classmethod
    def _validate_tier(cls, v: Any) -> Tier:
        return parse_tier(v)

    @field_validator("api_key_ref")
    @classmethod
    def _validate_api_key_ref(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if not (v.startswith("env:") or v.startswith("keyring:")):
            raise ValueError("api_key_ref must start with 'env:' or 'keyring:'")
        if v.startswith("env:") and not v[4:].strip():
            raise ValueError("api_key_ref 'env:' requires a variable name")
        if v.startswith("keyring:") and "/" not in v[8:]:
            raise ValueError("api_key_ref 'keyring:' must use 'keyring:<service>/<user>'")
        return v

    @model_validator(mode="after")
    def _validate_endpoint_rules(self) -> "ModelEndpoint":
        if not self.roles:
            raise ValueError(f"Endpoint '{self.id}' must declare at least one role")
        if self.driver == "agent_cli" and self.cli is None:
            raise ValueError(f"Endpoint '{self.id}' with driver='agent_cli' requires 'cli'")
        if self.base_url:
            parsed = urlparse(self.base_url)
            if parsed.scheme not in {"http", "https"}:
                raise ValueError(f"Endpoint '{self.id}' base_url must use http or https")
            if parsed.scheme == "http" and not is_private_or_loopback_host(self.base_url):
                raise ValueError(
                    f"Endpoint '{self.id}' uses plain http to non-private host; https is required"
                )
        if self.tier == Tier.T0_LOCAL and self.base_url and not is_private_or_loopback_host(self.base_url):
            raise ValueError(
                f"Endpoint '{self.id}' at T0_LOCAL must use a loopback/private address"
            )
        return self


class ModelsFileConfig(BaseModel):
    """Top-level schema for models.toml."""

    model_config = ConfigDict(extra="forbid")

    endpoint: list[ModelEndpoint] = Field(default_factory=list)


class CommandsConfig(BaseModel):
    """Target test and check command definitions."""

    model_config = ConfigDict(extra="forbid")

    full_suite: list[str]
    targeted: list[str]
    guardrails: list[str] = Field(default_factory=list)
    ui_check: list[str] = Field(default_factory=list)
    lint_sarif: list[str] = Field(default_factory=list)
    lint_diagnostics: list[str] = Field(default_factory=list)
    syntax_check: list[str] = Field(default_factory=list)


class EnvConfig(BaseModel):
    """Target subprocess environment rules."""

    model_config = ConfigDict(extra="forbid")

    unset: list[str] = Field(default_factory=list)


class ConventionsConfig(BaseModel):
    """Target repo conventions for rule rubrics and brief generation."""

    model_config = ConfigDict(extra="forbid")

    rules_file: str = "AGENTS.md"
    tracker: str = "action_tracking.md"
    briefs_dir: str = "docs/tasks"
    id_pattern: str = r"ACT-(\d+)"
    forbidden_words: list[str] = Field(default_factory=list)


class FilesConfig(BaseModel):
    """Target file classification globs."""

    model_config = ConfigDict(extra="forbid")

    secret_file: list[str] = Field(default_factory=list)
    client_data: list[str] = Field(default_factory=list)
    public_oss: list[str] = Field(default_factory=list)
    ignore_review: list[str] = Field(default_factory=list)


class TierBudgetConfig(BaseModel):
    """Per-tier resource limits."""

    model_config = ConfigDict(extra="forbid")

    calls: int | None = None
    tokens: int | None = None
    wall_s: float | None = None
    sessions: int | None = None


class BudgetConfig(BaseModel):
    """Scalable budget settings for a target profile."""

    model_config = ConfigDict(extra="forbid")

    scale: float = 1.0
    max_wall_s: float = 3600.0
    T0_LOCAL: TierBudgetConfig | None = None
    T1_TRUSTED_HOST: TierBudgetConfig | None = None
    T2_ENTERPRISE: TierBudgetConfig | None = None
    T3_PUBLIC: TierBudgetConfig | None = None


class UiViewportConfig(BaseModel):
    """Browser viewport dimensions for UI/UX checks."""

    model_config = ConfigDict(extra="forbid")

    name: str = "desktop"
    width: int = 1440
    height: int = 900

    @model_validator(mode="after")
    def _validate_dimensions(self) -> "UiViewportConfig":
        if self.width < 200 or self.height < 200:
            raise ValueError(f"Viewport '{self.name}' must be at least 200x200 (got {self.width}x{self.height})")
        return self


class UiPersonaConfig(BaseModel):
    """Persona and goal specification for goal-driven UI simulation."""

    model_config = ConfigDict(extra="forbid")

    id: str
    role: str
    goal: str
    start_route: str = "/"
    max_steps: int = 12

    @model_validator(mode="after")
    def _validate_steps(self) -> "UiPersonaConfig":
        if self.max_steps < 1:
            raise ValueError(f"Persona '{self.id}' max_steps must be >= 1")
        return self


class UiAuthRoleConfig(BaseModel):
    """Authentication role configuration for multi-role RBAC UI testing."""

    model_config = ConfigDict(extra="forbid")

    name: str
    login_route: str = "/login"
    credentials: dict[str, str] = Field(default_factory=dict)
    protected_routes: list[str] = Field(default_factory=list)


class UiApiContractConfig(BaseModel):
    """Zero-content JSON key contract expectations for loopback UI API endpoints."""

    model_config = ConfigDict(extra="forbid")

    path_prefix: str
    required_keys: list[str] = Field(default_factory=list)
    forbidden_keys: list[str] = Field(default_factory=list)


class UiConfig(BaseModel):
    """Sandbox app-server, Feature Map crawl, and browser verification settings."""

    model_config = ConfigDict(extra="forbid")

    start_cmd: list[str] = Field(default_factory=list)
    base_url: str = ""
    allow_non_loopback: bool = False
    ready_url: str = "/"
    ready_timeout_s: float = 30.0
    navigation_timeout_ms: int = 15000
    wait_until: UiWaitUntil = "networkidle"
    routes: list[str] = Field(default_factory=lambda: ["/"])
    warmup_routes: list[str] = Field(default_factory=list)
    feature_map_seed: str | None = None
    max_crawl_states: int = 30
    viewports: list[UiViewportConfig] = Field(
        default_factory=lambda: [
            UiViewportConfig(name="desktop", width=1440, height=900),
            UiViewportConfig(name="mobile", width=390, height=844),
        ]
    )
    personas: list[UiPersonaConfig] = Field(default_factory=list)
    auth_roles: list[UiAuthRoleConfig] = Field(default_factory=list)
    chaos_fault_api: bool = False
    verify_reload_persistence: bool = False
    api_contracts: list[UiApiContractConfig] = Field(default_factory=list)
    check_security_headers: bool = False
    mask_selectors: list[str] = Field(default_factory=list)
    visual_diff_threshold: float = 0.05
    check_ui_smells: bool = True
    vision_rubric: UiVisionRubric = "both"
    ignore_console_patterns: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_ui_config(self) -> "UiConfig":
        if self.ready_timeout_s <= 0:
            raise ValueError("ui.ready_timeout_s must be > 0")
        if self.navigation_timeout_ms < 1000:
            raise ValueError("ui.navigation_timeout_ms must be >= 1000")
        if self.max_crawl_states < 1:
            raise ValueError("ui.max_crawl_states must be >= 1")
        if not (0.0 <= self.visual_diff_threshold <= 1.0):
            raise ValueError("ui.visual_diff_threshold must be between 0.0 and 1.0")
        if self.base_url:
            parsed = urlparse(self.base_url)
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("ui.base_url must use http or https")
            if not self.allow_non_loopback and not is_loopback_host(self.base_url):
                raise ValueError(
                    f"ui.base_url '{self.base_url}' must target loopback (127.0.0.1, localhost, or ::1)"
                )
        return self


class UiFormFieldSchema(BaseModel):
    """Schema describing an interactive input field captured on a UI state node."""

    model_config = ConfigDict(extra="forbid")

    name: str
    field_type: str = "text"
    label: str = ""
    required: bool = False
    pattern: str | None = None
    min_value: str | None = None
    max_value: str | None = None
    options: list[str] = Field(default_factory=list)
    accept: str | None = None


class UiStateNode(BaseModel):
    """Distinct UI state node keyed by route and ARIA structural signature."""

    model_config = ConfigDict(extra="forbid")

    id: str
    route: str
    aria_signature: str
    title: str = ""
    preconditions: list[str] = Field(default_factory=list)
    form_fields: list[UiFormFieldSchema] = Field(default_factory=list)
    interactive_controls: list[str] = Field(default_factory=list)


class UiTransitionEdge(BaseModel):
    """Directed user-journey transition edge between two UiStateNode states."""

    model_config = ConfigDict(extra="forbid")

    id: str
    from_state: str
    to_state: str
    trigger: str
    outcome_kind: UiOutcomeKind = "happy_path"
    data_profile: str = "default"
    status: UiEdgeStatus = "untested"


class FeatureMap(BaseModel):
    """Persistent user-journey Feature Map graph for coverage-driven UI testing."""

    model_config = ConfigDict(extra="forbid")

    target: str
    version: int = 1
    states: list[UiStateNode] = Field(default_factory=list)
    edges: list[UiTransitionEdge] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_graph(self) -> "FeatureMap":
        state_ids: set[str] = set()
        for st in self.states:
            if st.id in state_ids:
                raise ValueError(f"Duplicate FeatureMap state id '{st.id}'")
            state_ids.add(st.id)
        edge_ids: set[str] = set()
        for edge in self.edges:
            if edge.id in edge_ids:
                raise ValueError(f"Duplicate FeatureMap edge id '{edge.id}'")
            edge_ids.add(edge.id)
            if edge.from_state not in state_ids:
                raise ValueError(f"Edge '{edge.id}' references unknown from_state '{edge.from_state}'")
            if edge.to_state not in state_ids:
                raise ValueError(f"Edge '{edge.id}' references unknown to_state '{edge.to_state}'")
        return self


_DEFAULT_ARCH_EXCLUDES: list[str] = [
    "**/.git/**",
    "**/.venv/**",
    "**/venv/**",
    "**/__pycache__/**",
    "**/node_modules/**",
    "**/dist/**",
    "**/build/**",
    "vendor/**",
    "**/vendor/**",
    "third_party/**",
    "**/third_party/**",
    "**/*.min.js",
    "**/*.min.mjs",
    "**/*.bundle.js",
    "tests/**",
    "test/**",
    "**/tests/**",
    "**/test/**",
    "test_*.py",
    "**/*_test.py",
    "**/*_test.go",
    "**/*.test.*",
    "**/*.spec.*",
]


class ArchLayerRule(BaseModel):
    """Declarative architectural layer boundary constraint."""

    model_config = ConfigDict(extra="forbid")

    name: str
    globs: list[str]
    forbid_imports_from: list[str] = Field(default_factory=list)
    allow_imports_from: list[str] | None = None


class ArchCanonicalOwnerRule(BaseModel):
    """Single-Source-of-Truth ownership constraint for a domain concept."""

    model_config = ConfigDict(extra="forbid")

    concept: str
    owner_globs: list[str]
    symbol_patterns: list[str] = Field(default_factory=list)


class ArchFrRule(BaseModel):
    """Axiomatic Functional Requirement (FR) mapped to Design Parameter (DP) module globs."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    dp_globs: list[str]
    description: str = ""

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        clean = value.strip()
        if not clean:
            raise ValueError("ArchFrRule.id cannot be empty")
        return clean

    @field_validator("dp_globs")
    @classmethod
    def _validate_dp_globs(cls, value: list[str]) -> list[str]:
        clean = [g.strip() for g in value if str(g).strip()]
        if not clean:
            raise ValueError("ArchFrRule.dp_globs must contain at least one glob pattern")
        return clean


class ArchFrCell(BaseModel):
    """Single non-zero entry in an FR-DP Axiomatic Design Matrix."""

    model_config = ConfigDict(extra="forbid")

    row_fr: str
    col_dp: str
    relation: Literal["self", "import", "transitive", "overlap", "co_change"]
    in_declared_upper_triangle: bool = False
    in_upper_triangle: bool = False
    witness_path: list[str] = Field(default_factory=list)


class ArchFrMatrix(BaseModel):
    """Evaluated FR-DP design matrix, topological reordering, and upper-triangle violations."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["uncoupled", "decoupled", "coupled"]
    declared_order: list[str]
    reordered_order: list[str]
    fr_names: dict[str, str] = Field(default_factory=dict)
    dp_modules: dict[str, list[str]] = Field(default_factory=dict)
    unmapped_frs: list[str] = Field(default_factory=list)
    cells: list[ArchFrCell] = Field(default_factory=list)
    coupled_groups: list[list[str]] = Field(default_factory=list)
    declared_upper_violations: int = 0
    reordered_upper_violations: int = 0
    suggested_break_edges: list[dict[str, Any]] = Field(default_factory=list)


class ArchConfig(BaseModel):
    """Enforceable architecture governance and entropy thresholds."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    include_globs: list[str] = Field(default_factory=list)
    exclude_globs: list[str] = Field(default_factory=lambda: list(_DEFAULT_ARCH_EXCLUDES))
    layers: list[ArchLayerRule] = Field(default_factory=list)
    canonical_owners: list[ArchCanonicalOwnerRule] = Field(default_factory=list)
    functional_requirements: list[ArchFrRule] = Field(default_factory=list)
    fr_transitive: bool = True
    fr_include_co_change: bool = False
    fr_enforce_declared_order: bool = True
    max_cycles: int = 0
    max_module_loc: int = 600
    max_fan_out: int = 15
    duplicate_min_lines: int = 12
    co_change_commits: int = 100
    co_change_min_commits: int = 4
    co_change_min_ratio: float = 0.6
    shallow_wrapper_max_body_lines: int = 25
    allow_barrel_files: bool = True
    entropy_budget_delta: int = 0

    @model_validator(mode="after")
    def _validate_unique_fr_ids(self) -> "ArchConfig":
        seen: set[str] = set()
        for fr in self.functional_requirements:
            if fr.id in seen:
                raise ValueError(f"Duplicate functional_requirements id '{fr.id}'")
            seen.add(fr.id)
        return self


class ArchModuleNode(BaseModel):
    """Discovered source module node in an architecture graph."""

    model_config = ConfigDict(extra="forbid")

    id: str
    language: str
    layer: str | None = None
    loc: int = 0
    symbols: list[str] = Field(default_factory=list)
    exported_symbols: list[str] = Field(default_factory=list)
    imports: list[str] = Field(default_factory=list)
    fan_in: int = 0
    fan_out: int = 0
    env_keys: list[str] = Field(default_factory=list)
    is_shallow_wrapper: bool = False
    churn_commits: int = 0


class ArchDependencyEdge(BaseModel):
    """Directed internal import or co-change edge in an architecture graph."""

    model_config = ConfigDict(extra="forbid")

    from_module: str
    to_module: str
    kind: Literal["import", "co_change"] = "import"
    weight: int = 1
    ratio: float | None = None
    in_cycle: bool = False
    layer_violation: str | None = None


class ArchMetrics(BaseModel):
    """Aggregate architecture health and weighted entropy scorecard."""

    model_config = ConfigDict(extra="forbid")

    total_modules: int = 0
    total_internal_edges: int = 0
    cycle_count: int = 0
    layer_violations: int = 0
    duplicate_clusters: int = 0
    temporal_couplings: int = 0
    shallow_modules: int = 0
    god_modules: int = 0
    dead_modules: int = 0
    ssot_drifts: int = 0
    fr_count: int = 0
    fr_coupled_groups: int = 0
    fr_upper_violations: int = 0
    fr_unmapped: int = 0
    entropy_score: int = 0


class ArchMap(BaseModel):
    """Persistent repository architecture graph and entropy metrics."""

    model_config = ConfigDict(extra="forbid")

    target: str
    target_sha: str = ""
    version: int = 1
    modules: list[ArchModuleNode] = Field(default_factory=list)
    edges: list[ArchDependencyEdge] = Field(default_factory=list)
    cycles: list[list[str]] = Field(default_factory=list)
    fr_matrix: ArchFrMatrix | None = None
    metrics: ArchMetrics = Field(default_factory=ArchMetrics)

    @model_validator(mode="after")
    def _validate_arch_graph(self) -> "ArchMap":
        seen: set[str] = set()
        for mod in self.modules:
            if mod.id in seen:
                raise ValueError(f"Duplicate ArchMap module id '{mod.id}'")
            seen.add(mod.id)
        return self


class RefactorTask(BaseModel):
    """Actionable architecture refactor item for coding agents or human review."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    title: str
    rule_id: str
    priority: Literal["P0", "P1", "P2"]
    target_modules: list[str]
    callers: list[str] = Field(default_factory=list)
    baseline_tests: list[str] = Field(default_factory=list)
    options: list[str] = Field(default_factory=list)
    recommended_option: str = ""
    deletion_checklist: list[str] = Field(default_factory=list)
    proposed_arch_rule: str | None = None
    needs_human_decision: bool = False
    decision_reason: str = ""


class TargetProfile(BaseModel):
    """Target project configuration loaded from config/profiles/<name>.toml."""

    model_config = ConfigDict(extra="forbid")

    name: str
    repo: str
    convention: Literal["ontologyagent", "generic"] = "generic"
    default_ref: str | None = None
    presidio_model: str = "en_core_web_lg"
    redaction_terms_ref: str | None = None
    commands: CommandsConfig
    env: EnvConfig = Field(default_factory=EnvConfig)
    conventions: ConventionsConfig = Field(default_factory=ConventionsConfig)
    files: FilesConfig = Field(default_factory=FilesConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    ui: UiConfig = Field(default_factory=UiConfig)
    arch: ArchConfig = Field(default_factory=ArchConfig)
    matrix_overrides: dict[str, Any] = Field(default_factory=dict)


class ModelTask(BaseModel):
    """Logical model invocation request."""

    model_config = ConfigDict(extra="forbid")

    role: Role
    system: str | None = None
    prompt: str
    payload_files: list[str] = Field(default_factory=list)
    payload_images: list[str] = Field(default_factory=list)
    prompt_kind: Literal["test_output", "ui_dom_tree"] = "test_output"
    json_schema: dict[str, Any] | None = None
    min_tier: Tier = Tier.T0_LOCAL
    exclude_families: list[str] = Field(default_factory=list)
    max_file_chars: int | None = None
    focus_lines: dict[str, int] = Field(default_factory=dict)


class ModelResult(BaseModel):
    """Response returned from a driver."""

    model_config = ConfigDict(extra="forbid")

    text: str
    endpoint_id: str
    tier: Tier
    model: str
    tokens_in: int = 0
    tokens_out: int = 0


class Receipt(BaseModel):
    """Zero-content telemetry receipt for one model invocation attempt."""

    model_config = ConfigDict(extra="forbid")

    receipt_id: str
    run_id: str
    endpoint_id: str
    tier: Tier
    model: str
    driver: str
    role: Role
    prompt_sha256_16: str
    latency_ms: float
    tokens_in: int = 0
    tokens_out: int = 0
    ok: bool = True
    error_kind: str = ""
    matrix_hash: str = ""
    created_at: str = Field(default_factory=utc_now_iso)


class Evidence(BaseModel):
    """Concrete verifiable backing attached to a Finding."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["command_output", "code_location", "model_opinion", "revert_proof", "repro_test"]
    detail: str
    command: list[str] | None = None
    exit_code: int | None = None
    endpoint_id: str | None = None


class Repro(BaseModel):
    """Executable reproduction command and optional unified test diff."""

    model_config = ConfigDict(extra="forbid")

    command: list[str]
    test_patch: str | None = None
    requires_ui_server: bool = False
    ui_trace_path: str | None = None


class Finding(BaseModel):
    """Normalized defect, failure, regression, or claim mismatch."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str
    probe: str
    category: FindingCategory
    severity: Severity
    title: str
    path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    symbol: str | None = None
    rule_id: str | None = None
    evidence: list[Evidence]
    repro: Repro | None = None
    status: FindingStatus
    sources: list[str]
    target_sha: str


class RunRecord(BaseModel):
    """Summary metadata for a TestAgent run."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    target: str
    target_sha: str
    since_sha: str | None = None
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: str | None = None
    status: str = "running"
    matrix_hash: str = ""


class EgressLedgerRecord(BaseModel):
    """Zero-content audit record for outbound model data preparation."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    endpoint_id: str
    tier: Tier
    matrix_hash: str
    files_sent: int
    files_denied: int
    spans_tokenized_by_category: dict[str, int] = Field(default_factory=dict)
    audit_result: str
    created_at: str = Field(default_factory=utc_now_iso)


class JsonDiagnostic(BaseModel):
    """Zero-content structural diagnostic for JSON parsing."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    failure_kind: str = ""
    char_count: int = 0
    raw_sha256_16: str = ""
    had_think_tag: bool = False
    had_code_fence: bool = False
    missing_keys: list[str] = Field(default_factory=list)
