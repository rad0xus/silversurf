from __future__ import annotations

import re

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class ClickjackingHeaderAnalysisError(ValueError):
    """Raised when clickjacking header analysis receives invalid input."""


class FrameProtectionStatus(str, Enum):
    PROTECTED_BY_XFO = "protected_by_xfo"
    PROTECTED_BY_CSP = "protected_by_csp"
    PROTECTED_BY_BOTH = "protected_by_both"
    NO_RECOGNIZED_PROTECTION = "no_recognized_protection"
    INVALID_OR_AMBIGUOUS = "invalid_or_ambiguous"


class HeaderSignal(str, Enum):
    XFO_DENY = "xfo_deny"
    XFO_SAMEORIGIN = "xfo_sameorigin"
    XFO_ALLOW_FROM = "xfo_allow_from"
    XFO_INVALID = "xfo_invalid"
    XFO_DUPLICATE = "xfo_duplicate"
    CSP_FRAME_ANCESTORS = "csp_frame_ancestors"
    CSP_FRAME_ANCESTORS_NONE = "csp_frame_ancestors_none"
    CSP_FRAME_ANCESTORS_SELF = "csp_frame_ancestors_self"
    CSP_FRAME_ANCESTORS_WILDCARD = "csp_frame_ancestors_wildcard"
    CSP_FRAME_ANCESTORS_INVALID = "csp_frame_ancestors_invalid"
    CSP_DUPLICATE = "csp_duplicate"
    CSP_MISSING_FRAME_ANCESTORS = "csp_missing_frame_ancestors"
    CSP_REPORT_ONLY = "csp_report_only"


@dataclass(frozen=True)
class HeaderObservation:
    name: str
    present: bool
    values: tuple[str, ...]

    def summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "present": self.present,
            "value_count": len(self.values),
        }


@dataclass(frozen=True)
class FrameProtectionIssue:
    signal: HeaderSignal
    severity: str
    description: str
    rationale: str
    requires_contextual_review: bool = True

    def summary(self) -> dict[str, Any]:
        return {
            "signal": self.signal.value,
            "severity": self.severity,
            "description": self.description,
            "rationale": self.rationale,
            "requires_contextual_review": self.requires_contextual_review,
        }


@dataclass(frozen=True)
class CSPFrameAncestors:
    present: bool
    sources: tuple[str, ...] = ()
    valid: bool = True
    report_only: bool = False
    duplicate_directive: bool = False

    @property
    def blocks_all_ancestors(self) -> bool:
        return self.present and self.valid and "'none'" in self.sources

    @property
    def restricts_to_self(self) -> bool:
        return self.present and self.valid and self.sources == ("'self'",)

    @property
    def permits_wildcard(self) -> bool:
        return self.present and self.valid and "*" in self.sources

    def summary(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "sources": list(self.sources),
            "valid": self.valid,
            "report_only": self.report_only,
            "duplicate_directive": self.duplicate_directive,
            "blocks_all_ancestors": self.blocks_all_ancestors,
            "restricts_to_self": self.restricts_to_self,
            "permits_wildcard": self.permits_wildcard,
        }


@dataclass(frozen=True)
class ClickjackingHeaderAnalysis:
    x_frame_options: HeaderObservation
    csp_enforced: HeaderObservation
    csp_report_only: HeaderObservation
    xfo_values: tuple[str, ...]
    csp_frame_ancestors: CSPFrameAncestors
    report_only_frame_ancestors: CSPFrameAncestors
    protection_status: FrameProtectionStatus
    signals: tuple[HeaderSignal, ...]
    issues: tuple[FrameProtectionIssue, ...]
    warnings: tuple[str, ...]

    @property
    def has_recognized_protection(self) -> bool:
        return self.protection_status in {
            FrameProtectionStatus.PROTECTED_BY_XFO,
            FrameProtectionStatus.PROTECTED_BY_CSP,
            FrameProtectionStatus.PROTECTED_BY_BOTH,
        }

    @property
    def has_frame_ancestors(self) -> bool:
        return self.csp_frame_ancestors.present

    @property
    def has_x_frame_options(self) -> bool:
        return self.x_frame_options.present

    def summary(self) -> dict[str, Any]:
        return {
            "protection_status": self.protection_status.value,
            "has_recognized_protection": self.has_recognized_protection,
            "has_x_frame_options": self.has_x_frame_options,
            "has_frame_ancestors": self.has_frame_ancestors,
            "x_frame_options": self.x_frame_options.summary(),
            "csp_enforced": self.csp_enforced.summary(),
            "csp_report_only": self.csp_report_only.summary(),
            "csp_frame_ancestors": (
                self.csp_frame_ancestors.summary()
            ),
            "report_only_frame_ancestors": (
                self.report_only_frame_ancestors.summary()
            ),
            "signals": sorted(signal.value for signal in self.signals),
            "issues": [issue.summary() for issue in self.issues],
            "warnings": list(self.warnings),
        }


class ClickjackingHeaderAnalyzer:
    """
    Analyze HTTP response headers relevant to framing protection.

    This analyzer does not establish whether a page is exploitable through
    clickjacking. Browser behavior, application context, framing controls,
    and sensitive user actions require separate validation.
    """

    _XFO_ALLOWED = {
        "deny",
        "sameorigin",
    }

    _CSP_HEADER_NAMES = (
        "content-security-policy",
        "content-security-policy-report-only",
    )

    def analyze(
        self,
        headers: dict[str, str] | list[tuple[str, str]] | tuple[
            tuple[str, str], ...
        ],
    ) -> ClickjackingHeaderAnalysis:
        normalized = self._normalize_headers(headers)

        xfo_values = tuple(
            normalized.get("x-frame-options", ())
        )
        csp_values = tuple(
            normalized.get("content-security-policy", ())
        )
        report_only_values = tuple(
            normalized.get(
                "content-security-policy-report-only",
                (),
            )
        )

        signals: set[HeaderSignal] = set()
        issues: list[FrameProtectionIssue] = []
        warnings: list[str] = []

        xfo_valid, xfo_protected, xfo_signals, xfo_warnings = (
            self._analyze_xfo(xfo_values)
        )
        signals.update(xfo_signals)
        warnings.extend(xfo_warnings)

        enforced_ancestors = self._analyze_csp_values(
            csp_values,
            report_only=False,
        )
        report_ancestors = self._analyze_csp_values(
            report_only_values,
            report_only=True,
        )

        signals.update(self._csp_signals(enforced_ancestors))
        signals.update(self._csp_signals(report_ancestors))

        if report_only_values:
            signals.add(HeaderSignal.CSP_REPORT_ONLY)
            warnings.append(
                "Content-Security-Policy-Report-Only reports policy "
                "violations but does not enforce framing restrictions"
            )

        if not enforced_ancestors.present:
            signals.add(HeaderSignal.CSP_MISSING_FRAME_ANCESTORS)

        if enforced_ancestors.duplicate_directive:
            signals.add(HeaderSignal.CSP_DUPLICATE)
            warnings.append(
                "Multiple frame-ancestors directives were observed; "
                "browser interpretation and policy construction require review"
            )

        if enforced_ancestors.present and not enforced_ancestors.valid:
            issues.append(
                FrameProtectionIssue(
                    signal=HeaderSignal.CSP_FRAME_ANCESTORS_INVALID,
                    severity="medium",
                    description=(
                        "The enforced frame-ancestors directive appears invalid"
                    ),
                    rationale=(
                        "An invalid or malformed directive may not provide "
                        "the intended framing restriction"
                    ),
                )
            )

        csp_protected = (
            enforced_ancestors.present
            and enforced_ancestors.valid
            and (
                enforced_ancestors.blocks_all_ancestors
                or enforced_ancestors.restricts_to_self
            )
        )

        if enforced_ancestors.permits_wildcard:
            issues.append(
                FrameProtectionIssue(
                    signal=HeaderSignal.CSP_FRAME_ANCESTORS_WILDCARD,
                    severity="medium",
                    description=(
                        "The frame-ancestors directive includes a wildcard source"
                    ),
                    rationale=(
                        "A wildcard source can permit framing by arbitrary "
                        "origins, depending on the complete policy"
                    ),
                )
            )

        if xfo_values and not xfo_valid:
            issues.append(
                FrameProtectionIssue(
                    signal=HeaderSignal.XFO_INVALID,
                    severity="medium",
                    description=(
                        "X-Frame-Options contains an unrecognized or "
                        "ambiguous value"
                    ),
                    rationale=(
                        "Browsers may ignore invalid or conflicting "
                        "X-Frame-Options values"
                    ),
                )
            )

        if len(xfo_values) > 1:
            issues.append(
                FrameProtectionIssue(
                    signal=HeaderSignal.XFO_DUPLICATE,
                    severity="medium",
                    description=(
                        "Multiple X-Frame-Options values were observed"
                    ),
                    rationale=(
                        "Duplicate or conflicting values can produce "
                        "inconsistent browser behavior"
                    ),
                )
            )

        if xfo_signals and HeaderSignal.XFO_ALLOW_FROM in xfo_signals:
            issues.append(
                FrameProtectionIssue(
                    signal=HeaderSignal.XFO_ALLOW_FROM,
                    severity="medium",
                    description=(
                        "X-Frame-Options uses the obsolete ALLOW-FROM directive"
                    ),
                    rationale=(
                        "ALLOW-FROM is not reliably supported by modern browsers; "
                        "use CSP frame-ancestors for origin-specific policies"
                    ),
                )
            )

        if (
            xfo_protected
            and csp_protected
        ):
            protection_status = FrameProtectionStatus.PROTECTED_BY_BOTH
        elif xfo_protected:
            protection_status = FrameProtectionStatus.PROTECTED_BY_XFO
        elif csp_protected:
            protection_status = FrameProtectionStatus.PROTECTED_BY_CSP
        elif (
            xfo_values
            or enforced_ancestors.present
        ):
            protection_status = FrameProtectionStatus.INVALID_OR_AMBIGUOUS
        else:
            protection_status = (
                FrameProtectionStatus.NO_RECOGNIZED_PROTECTION
            )

        if protection_status == FrameProtectionStatus.NO_RECOGNIZED_PROTECTION:
            issues.append(
                FrameProtectionIssue(
                    signal=HeaderSignal.CSP_MISSING_FRAME_ANCESTORS,
                    severity="medium",
                    description=(
                        "No recognized enforced framing protection "
                        "was identified"
                    ),
                    rationale=(
                        "The response does not expose a recognized "
                        "X-Frame-Options or enforced frame-ancestors policy"
                    ),
                )
            )

        if (
            xfo_protected
            and enforced_ancestors.present
            and enforced_ancestors.valid
            and not csp_protected
        ):
            warnings.append(
                "X-Frame-Options appears restrictive, but the enforced "
                "CSP frame-ancestors policy does not provide an equivalent "
                "restriction; modern browsers prioritize CSP"
            )

        if (
            report_ancestors.present
            and not enforced_ancestors.present
        ):
            warnings.append(
                "A frame-ancestors directive exists only in a report-only "
                "policy and therefore does not enforce framing protection"
            )

        if not xfo_values and not csp_values and not report_only_values:
            warnings.append(
                "Neither X-Frame-Options nor a Content-Security-Policy "
                "header was observed"
            )

        return ClickjackingHeaderAnalysis(
            x_frame_options=HeaderObservation(
                name="X-Frame-Options",
                present=bool(xfo_values),
                values=xfo_values,
            ),
            csp_enforced=HeaderObservation(
                name="Content-Security-Policy",
                present=bool(csp_values),
                values=csp_values,
            ),
            csp_report_only=HeaderObservation(
                name="Content-Security-Policy-Report-Only",
                present=bool(report_only_values),
                values=report_only_values,
            ),
            xfo_values=xfo_values,
            csp_frame_ancestors=enforced_ancestors,
            report_only_frame_ancestors=report_ancestors,
            protection_status=protection_status,
            signals=tuple(sorted(signals, key=lambda item: item.value)),
            issues=tuple(issues),
            warnings=tuple(dict.fromkeys(warnings)),
        )

    def analyze_response(self, response: Any) -> ClickjackingHeaderAnalysis:
        """Analyze headers from a shared HttpResponse instance."""
        if not hasattr(response, "headers"):
            raise ClickjackingHeaderAnalysisError(
                "Response does not expose headers"
            )

        return self.analyze(response.headers)

    @staticmethod
    def _normalize_headers(
        headers: dict[str, str] | list[tuple[str, str]] | tuple[
            tuple[str, str], ...
        ],
    ) -> dict[str, list[str]]:
        if isinstance(headers, dict):
            items = list(headers.items())
        elif isinstance(headers, (list, tuple)):
            items = list(headers)
        else:
            raise ClickjackingHeaderAnalysisError(
                "headers must be a dictionary or sequence of name/value pairs"
            )

        normalized: dict[str, list[str]] = {}

        for item in items:
            if (
                not isinstance(item, (list, tuple))
                or len(item) != 2
            ):
                raise ClickjackingHeaderAnalysisError(
                    "Each header entry must contain a name and value"
                )

            name, value = item

            if not isinstance(name, str) or not isinstance(value, str):
                raise ClickjackingHeaderAnalysisError(
                    "Header names and values must be strings"
                )

            if not name or any(
                ord(char) < 33 or ord(char) > 126
                for char in name
            ):
                raise ClickjackingHeaderAnalysisError(
                    "Header name contains invalid characters"
                )

            if "\r" in value or "\n" in value or "\x00" in value:
                raise ClickjackingHeaderAnalysisError(
                    "Header value contains invalid control characters"
                )

            key = name.casefold().strip()
            normalized.setdefault(key, []).append(value.strip())

        return normalized

    @classmethod
    def _analyze_xfo(
        cls,
        values: tuple[str, ...],
    ) -> tuple[
        bool,
        bool,
        set[HeaderSignal],
        list[str],
    ]:
        signals: set[HeaderSignal] = set()
        warnings: list[str] = []

        if not values:
            return False, False, signals, warnings

        if len(values) > 1:
            signals.add(HeaderSignal.XFO_DUPLICATE)

        parsed_values = [
            value.strip().casefold()
            for value in values
        ]

        if len(set(parsed_values)) > 1:
            warnings.append(
                "X-Frame-Options values conflict"
            )

        if len(parsed_values) != 1:
            signals.add(HeaderSignal.XFO_INVALID)
            return False, False, signals, warnings

        value = parsed_values[0]

        if value == "deny":
            signals.add(HeaderSignal.XFO_DENY)
            return True, True, signals, warnings

        if value == "sameorigin":
            signals.add(HeaderSignal.XFO_SAMEORIGIN)
            return True, True, signals, warnings

        if value.startswith("allow-from "):
            signals.add(HeaderSignal.XFO_ALLOW_FROM)
            return False, False, signals, warnings

        signals.add(HeaderSignal.XFO_INVALID)
        return False, False, signals, warnings

    @staticmethod
    def _analyze_csp_values(
        values: tuple[str, ...],
        report_only: bool,
    ) -> CSPFrameAncestors:
        if not values:
            return CSPFrameAncestors(
                present=False,
                report_only=report_only,
            )

        directives: list[list[str]] = []

        for policy in values:
            for raw_directive in policy.split(";"):
                parts = raw_directive.strip().split()

                if not parts:
                    continue

                if parts[0].casefold() == "frame-ancestors":
                    directives.append(parts[1:])

        if not directives:
            return CSPFrameAncestors(
                present=False,
                report_only=report_only,
            )

        if len(directives) > 1:
            return CSPFrameAncestors(
                present=True,
                sources=tuple(directives[0]),
                valid=False,
                report_only=report_only,
                duplicate_directive=True,
            )

        sources = tuple(directives[0])

        if not sources:
            return CSPFrameAncestors(
                present=True,
                sources=(),
                valid=False,
                report_only=report_only,
            )

        normalized_sources = tuple(
            source.casefold()
            for source in sources
        )

        if (
            "'none'" in normalized_sources
            and len(normalized_sources) > 1
        ):
            return CSPFrameAncestors(
                present=True,
                sources=normalized_sources,
                valid=False,
                report_only=report_only,
            )

        if any(
            source in {"'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'"}
            for source in normalized_sources
        ):
            return CSPFrameAncestors(
                present=True,
                sources=normalized_sources,
                valid=False,
                report_only=report_only,
            )

        if any(
            not ClickjackingHeaderAnalyzer._valid_ancestor_source(source)
            for source in normalized_sources
        ):
            return CSPFrameAncestors(
                present=True,
                sources=normalized_sources,
                valid=False,
                report_only=report_only,
            )

        return CSPFrameAncestors(
            present=True,
            sources=normalized_sources,
            valid=True,
            report_only=report_only,
        )

    @staticmethod
    def _valid_ancestor_source(source: str) -> bool:
        if source in {"'none'", "'self'", "*"}:
            return True

        if source.startswith("'") and source.endswith("'"):
            return False

        if source == "data:" or source == "blob:":
            return False

        if source.startswith("https://") or source.startswith("http://"):
            return bool(
                re.fullmatch(
                    r"https?://[^\s;]+",
                    source,
                    flags=re.IGNORECASE,
                )
            )

        if source.startswith("*."):
            return bool(
                re.fullmatch(
                    r"\*\.[a-z0-9.-]+(?::\d+)?",
                    source,
                    flags=re.IGNORECASE,
                )
            )

        if source.startswith("http:") or source.startswith("https:"):
            return False

        return bool(
            re.fullmatch(
                r"[a-z0-9.-]+(?::\d+)?",
                source,
                flags=re.IGNORECASE,
            )
        )

    @staticmethod
    def _csp_signals(
        analysis: CSPFrameAncestors,
    ) -> set[HeaderSignal]:
        signals: set[HeaderSignal] = set()

        if not analysis.present:
            return signals

        signals.add(HeaderSignal.CSP_FRAME_ANCESTORS)

        if analysis.duplicate_directive:
            signals.add(HeaderSignal.CSP_DUPLICATE)

        if not analysis.valid:
            signals.add(HeaderSignal.CSP_FRAME_ANCESTORS_INVALID)
            return signals

        if analysis.blocks_all_ancestors:
            signals.add(HeaderSignal.CSP_FRAME_ANCESTORS_NONE)

        if analysis.restricts_to_self:
            signals.add(HeaderSignal.CSP_FRAME_ANCESTORS_SELF)

        if analysis.permits_wildcard:
            signals.add(HeaderSignal.CSP_FRAME_ANCESTORS_WILDCARD)

        return signals

    def summary(self) -> dict[str, str]:
        return {
            "module": "clickjacking",
            "component": "header_analysis",
            "mode": "passive",
            "scope": (
                "X-Frame-Options and Content-Security-Policy "
                "framing directives"
            ),
            "limitations": (
                "Header analysis does not establish browser behavior "
                "or clickjacking exploitability"
            ),
        }