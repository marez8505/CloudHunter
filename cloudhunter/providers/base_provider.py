"""Abstract base class for cloud provider auditors."""

from __future__ import annotations

import abc
from typing import Any, Dict, List

from cloudhunter.utils import AuditResult, Finding


class BaseCloudProvider(abc.ABC):
    """All cloud provider auditors extend this class.

    Sub-classes must implement ``run_all_checks`` which populates an
    ``AuditResult`` with ``Finding`` objects.
    """

    # Provider label used in findings
    PROVIDER_LABEL: str = "UNKNOWN"

    def __init__(self, config: Dict[str, Any], config_file: str = "") -> None:
        self.config      = config
        self.config_file = config_file
        self.result      = AuditResult(
            provider    = self.PROVIDER_LABEL,
            config_file = config_file,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def audit(self) -> AuditResult:
        """Run all checks and return the AuditResult."""
        self.run_all_checks()
        self._populate_metadata()
        return self.result

    # ------------------------------------------------------------------
    # Abstract
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def run_all_checks(self) -> None:
        """Subclasses must implement all provider-specific checks here."""

    # ------------------------------------------------------------------
    # Helpers available to subclasses
    # ------------------------------------------------------------------

    def _add(self, finding: Finding) -> None:
        self.result.add(finding)

    def _get(self, *keys, default=None):
        """Safely traverse nested dict using a key path."""
        obj = self.config
        for k in keys:
            if not isinstance(obj, dict):
                return default
            obj = obj.get(k, default)
        return obj

    def _populate_metadata(self) -> None:
        """Populate result metadata from config top-level fields."""
        for key in ("account_id", "subscription_id", "project_id",
                    "region", "account_name", "subscription_name", "project_name"):
            val = self.config.get(key)
            if val:
                self.result.metadata[key] = val
