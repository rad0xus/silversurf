from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional
from urllib.parse import quote


class PathVariantError(Exception):
    """Raised when path traversal variant analysis fails."""


class PathVariantCategory(str, Enum):
    PARENT_DIRECTORY = "parent_directory"
    URL_ENCODED = "url_encoded"
    DOUBLE_ENCODED = "double_encoded"
    WINDOWS_SEPARATOR = "windows_separator"
    ABSOLUTE_PATH = "absolute_path"
    NESTED_PATH = "nested_path"
    PREFIX_BYPASS = "prefix_bypass"
    EXTENSION_HANDLING = "extension_handling"
    NULL_BYTE = "null_byte"


@dataclass(frozen=True)
class PathTraversalVariant:
    value: str
    category: PathVariantCategory
    description: str
    transformation: str
    requires_manual_review: bool = True


@dataclass
class PathVariantReport:
    original_value: str
    variants: list[PathTraversalVariant] = field(default_factory=list)
    skipped_transformations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def variant_count(self) -> int:
        return len(self.variants)

    def summary(self) -> dict:
        return {
            "original_value": self.original_value,
            "variant_count": self.variant_count,
            "variants": [
                {
                    "value": variant.value,
                    "category": variant.category.value,
                    "description": variant.description,
                    "transformation": variant.transformation,
                    "requires_manual_review": variant.requires_manual_review,
                }
                for variant in self.variants
            ],
            "skipped_transformations": list(self.skipped_transformations),
            "warnings": list(self.warnings),
        }


class PathTraversalVariantAnalyzer:
    """
    Generates a small, bounded set of path-syntax variants for controlled
    validation planning.

    This class does not submit requests, access files, or determine whether
    a target is vulnerable. Generated values must only be used against
    explicitly authorized endpoints.

    Variants are syntactic test candidates, not instructions to read
    sensitive system files.
    """

    _DEFAULT_MAX_VARIANTS = 32
    _DEFAULT_MAX_VALUE_LENGTH = 2048

    def __init__(
        self,
        max_variants: int = _DEFAULT_MAX_VARIANTS,
        max_value_length: int = _DEFAULT_MAX_VALUE_LENGTH,
        allow_null_byte: bool = False,
        allow_absolute_paths: bool = False,
    ) -> None:
        if (
            isinstance(max_variants, bool)
            or not isinstance(max_variants, int)
            or max_variants <= 0
        ):
            raise PathVariantError(
                "max_variants must be a positive integer."
            )

        if (
            isinstance(max_value_length, bool)
            or not isinstance(max_value_length, int)
            or max_value_length <= 0
        ):
            raise PathVariantError(
                "max_value_length must be a positive integer."
            )

        self.max_variants = max_variants
        self.max_value_length = max_value_length
        self.allow_null_byte = allow_null_byte
        self.allow_absolute_paths = allow_absolute_paths

    def analyze(
        self,
        value: str,
        include_double_encoding: bool = True,
        include_windows_separators: bool = True,
        include_nested_paths: bool = True,
        include_prefix_variants: bool = True,
        include_extension_variants: bool = True,
    ) -> PathVariantReport:
        self._validate_value(value)

        report = PathVariantReport(original_value=value)
        variants: dict[tuple[str, PathVariantCategory], PathTraversalVariant] = {}

        self._add_variant(
            variants,
            value,
            PathVariantCategory.PARENT_DIRECTORY,
            "Baseline parent-directory component.",
            "baseline",
            report,
        )

        encoded = self._url_encode(value)

        self._add_variant(
            variants,
            encoded,
            PathVariantCategory.URL_ENCODED,
            "URL-encoded representation of the supplied value.",
            "percent_encode",
            report,
        )

        if include_double_encoding:
            double_encoded = self._url_encode(encoded)

            self._add_variant(
                variants,
                double_encoded,
                PathVariantCategory.DOUBLE_ENCODED,
                "Second URL-encoding pass over the encoded value.",
                "double_percent_encode",
                report,
            )

        if include_windows_separators:
            windows_value = value.replace("/", "\\")

            self._add_variant(
                variants,
                windows_value,
                PathVariantCategory.WINDOWS_SEPARATOR,
                "Replace forward slashes with Windows-style separators.",
                "replace_forward_slashes",
                report,
            )

        if include_nested_paths:
            nested_value = value.replace("../", "..\\")
            nested_value = nested_value.replace("..\\", "..\\\\", 1)

            self._add_variant(
                variants,
                nested_value,
                PathVariantCategory.NESTED_PATH,
                "Generate a mixed-separator representation.",
                "mixed_path_separators",
                report,
            )

        if self.allow_absolute_paths:
            self._add_variant(
                variants,
                "/" + value.lstrip("/"),
                PathVariantCategory.ABSOLUTE_PATH,
                "Represent the value as a POSIX-style absolute path.",
                "posix_absolute",
                report,
            )
        else:
            report.skipped_transformations.append(
                "absolute_path: disabled by configuration"
            )

        if include_prefix_variants:
            self._add_variant(
                variants,
                "./" + value.lstrip("./"),
                PathVariantCategory.PREFIX_BYPASS,
                "Add a current-directory prefix.",
                "current_directory_prefix",
                report,
            )

            self._add_variant(
                variants,
                "subdir/../" + value.lstrip("/"),
                PathVariantCategory.PREFIX_BYPASS,
                "Add a normalized intermediate directory component.",
                "intermediate_directory_prefix",
                report,
            )

        if include_extension_variants:
            if "." not in value.rsplit("/", 1)[-1]:
                self._add_variant(
                    variants,
                    value + ".txt",
                    PathVariantCategory.EXTENSION_HANDLING,
                    "Append a harmless text-file extension.",
                    "append_text_extension",
                    report,
                )

            if value.endswith("."):
                report.warnings.append(
                    "The supplied value already ends with a dot; "
                    "extension handling was not modified."
                )

        if self.allow_null_byte:
            self._add_variant(
                variants,
                value + "\x00",
                PathVariantCategory.NULL_BYTE,
                "Append a null byte for legacy parsing behavior analysis.",
                "append_null_byte",
                report,
            )
        else:
            report.skipped_transformations.append(
                "null_byte: disabled by configuration"
            )

        report.variants = list(variants.values())[: self.max_variants]

        if len(variants) > self.max_variants:
            report.warnings.append(
                "The configured maximum variant count was reached."
            )

        if not report.variants:
            report.warnings.append(
                "No distinct variants were generated."
            )

        return report

    def analyze_many(
        self,
        values: Iterable[str],
        **options,
    ) -> list[PathVariantReport]:
        if isinstance(values, (str, bytes)):
            raise PathVariantError(
                "values must be an iterable of strings, not a single string."
            )

        try:
            iterator = iter(values)
        except TypeError as exc:
            raise PathVariantError(
                "values must be iterable."
            ) from exc

        reports = []

        for value in iterator:
            reports.append(self.analyze(value, **options))

        return reports

    def _validate_value(self, value: str) -> None:
        if not isinstance(value, str):
            raise PathVariantError(
                "Path value must be a string."
            )

        if not value:
            raise PathVariantError(
                "Path value must not be empty."
            )

        if len(value) > self.max_value_length:
            raise PathVariantError(
                "Path value exceeds the configured length limit."
            )

        if any(ord(character) < 32 and character != "\x00" for character in value):
            raise PathVariantError(
                "Path value contains unsupported control characters."
            )

        if "\x00" in value and not self.allow_null_byte:
            raise PathVariantError(
                "Null bytes in input require allow_null_byte=True."
            )

    def _add_variant(
        self,
        variants: dict[
            tuple[str, PathVariantCategory],
            PathTraversalVariant,
        ],
        value: str,
        category: PathVariantCategory,
        description: str,
        transformation: str,
        report: PathVariantReport,
    ) -> None:
        if value == report.original_value:
            return

        if len(value) > self.max_value_length:
            report.skipped_transformations.append(
                f"{transformation}: generated value exceeds length limit"
            )
            return

        key = (value, category)

        if key in variants:
            return

        variants[key] = PathTraversalVariant(
            value=value,
            category=category,
            description=description,
            transformation=transformation,
        )

    @staticmethod
    def _url_encode(value: str) -> str:
        return quote(value, safe="")