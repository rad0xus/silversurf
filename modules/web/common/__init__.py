"""
Shared utilities for Silversurf web security modules.

Common components provide reusable parsing, normalization,
request/response analysis, and comparison helpers.

These utilities remain vulnerability-agnostic.
Vulnerability-specific logic belongs in the corresponding module.
"""

__all__ = [
    "url_utils",
    "html_parser",
    "forms",
    "parameters",
    "headers",
    "cookies",
    "redirects",
    "javascript_analyzer",
    "response_comparator",
]