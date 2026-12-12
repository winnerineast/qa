"""Path resolution for TestAgent state, config, and profile references."""

from __future__ import annotations

import os
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PKG_ROOT = Path(__file__).resolve().parent


def get_repo_root() -> Path:
    """Return the TestAgent repository root directory."""
    return _REPO_ROOT


def get_testagent_home() -> Path:
    """Return the root directory for TestAgent runtime state (never inside repo)."""
    override = os.environ.get("TESTAGENT_HOME", "").strip()
    if override:
        return Path(override)
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        return Path(local_app) / "testagent"
    return Path.home() / ".local" / "share" / "testagent"


def get_models_config_path() -> Path:
    """Return the models.toml path from TESTAGENT_MODELS or user home."""
    override = os.environ.get("TESTAGENT_MODELS", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".testagent" / "models.toml"


def get_target_dir(target: str) -> Path:
    """Return state directory for a named target project."""
    return get_testagent_home() / target


def get_findings_db_path(target: str) -> Path:
    """Return SQLite findings DB path for a target project."""
    return get_target_dir(target) / "findings.db"


def get_vault_db_path(target: str) -> Path:
    """Return SQLite token vault DB path for a target project."""
    return get_target_dir(target) / "vault.db"


def get_default_matrix_path() -> Path:
    """Return packaged default permission_matrix.toml path."""
    return _PKG_ROOT / "data" / "permission_matrix.toml"


def get_default_models_example_path() -> Path:
    """Return packaged default models.example.toml path."""
    return _PKG_ROOT / "data" / "models.example.toml"


def get_plugin_bundle_dir() -> Path:
    """Return packaged cross-agent plugin bundle root directory."""
    return _PKG_ROOT / "plugin_bundle"


def get_profile_path(name_or_path: str | Path) -> Path:
    """Resolve a target profile name, bundled profile, or TESTAGENT_HOME/<target>/profile.toml."""
    candidate = Path(name_or_path)
    if candidate.suffix.lower() == ".toml" or candidate.is_absolute() or len(candidate.parts) > 1:
        return candidate
    bundled = _REPO_ROOT / "config" / "profiles" / f"{name_or_path}.toml"
    if bundled.is_file():
        return bundled
    local_prof = get_target_dir(str(name_or_path)) / "profile.toml"
    if local_prof.is_file():
        return local_prof
    return bundled


def resolve_file_ref(ref: str) -> Path:
    """Resolve a `file:` reference, honoring TESTAGENT_HOME substitution."""
    raw = ref[5:] if ref.startswith("file:") else ref
    home = get_testagent_home()
    normalized = raw.replace("\\", "/")
    for prefix in ("%LOCALAPPDATA%/testagent/", "${TESTAGENT_HOME}/", "%TESTAGENT_HOME%/"):
        if normalized.startswith(prefix):
            return home / normalized[len(prefix) :]
    if normalized in ("%LOCALAPPDATA%/testagent", "${TESTAGENT_HOME}", "%TESTAGENT_HOME%"):
        return home
    expanded = os.path.expandvars(raw)
    return Path(expanded).expanduser()
