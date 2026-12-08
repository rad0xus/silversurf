"""Tests for response comparison."""

from modules.web.common.response_comparator import (
    ResponseSnapshot,
    compare_responses,
)


def snapshot(status=200, body=b"hello", headers=None, truncated=False):
    return ResponseSnapshot(
        status_code=status,
        headers=headers or {"Content-Type": "text/plain"},
        body=body,
        url="https://example.com/test",
        truncated=truncated,
    )


def test_identical_responses_have_no_differences():
    first = snapshot()
    second = snapshot()
    comparison = compare_responses(first, second)
    assert not comparison.has_differences


def test_status_security_header_and_body_changes_are_observed():
    baseline = snapshot(headers={"Content-Type": "text/plain", "X-Frame-Options": "DENY"})
    candidate = snapshot(status=403, body=b"denied", headers={"Content-Type": "text/plain"})
    comparison = compare_responses(baseline, candidate)

    assert comparison.status_changed
    assert comparison.headers_changed
    assert comparison.body_changed
    assert any(d.category == "header" and d.significant for d in comparison.differences)


def test_truncated_comparison_is_explicit():
    comparison = compare_responses(snapshot(body=b"partial", truncated=True), snapshot(body=b"other", truncated=True))
    assert comparison.truncated_comparison
    assert comparison.warnings
