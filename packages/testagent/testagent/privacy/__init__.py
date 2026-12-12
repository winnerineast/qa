"""Privacy layer public exports."""

from testagent.privacy.auditor import EgressAuditor, EgressGuard
from testagent.privacy.classify import FileClassification, classify_file
from testagent.privacy.matrix import MatrixValidationError, PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline, PreparedFile, WorkspacePrepStats
from testagent.privacy.rehydrate import PatchRehydrationResult, RehydrationResult, Rehydrator
from testagent.privacy.vault import TokenVault

__all__ = [
    "DeniedFile",
    "EgressAuditor",
    "EgressGuard",
    "FileClassification",
    "FilterPipeline",
    "MatrixValidationError",
    "PatchRehydrationResult",
    "PermissionMatrix",
    "PreparedFile",
    "RehydrationResult",
    "Rehydrator",
    "TokenVault",
    "WorkspacePrepStats",
    "classify_file",
]
