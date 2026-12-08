"""Tests for response analysis."""

from core.http_client import HttpResponse
from core.response_analyzer import ResponseAnalyzer


def make_response(body=b"<html><title>Login</title><body>Invalid credentials</body></html>", truncated=False, status=200):
    return HttpResponse(
        status_code=status,
        reason="OK",
        url="https://example.com/login",
        headers={"Content-Type": "text/html", "Set-Cookie": "session=secret; HttpOnly"},
        body=body,
        elapsed_seconds=0.1,
        truncated=truncated,
    )


def test_analyze_response_observations_and_markers():
    observation = ResponseAnalyzer().analyze(make_response())
    assert observation.status_code == 200
    assert observation.title == "Login"
    assert "authentication_failure" in observation.markers


def test_truncated_and_sensitive_redaction():
    response = make_response(b"token=abcdef Authorization: Bearer secret", truncated=True)
    observation = ResponseAnalyzer().analyze(response)
    assert "abcdef" not in observation.normalized_fingerprint
    assert "secret" not in observation.normalized_fingerprint
