"""Tests for target scope validation."""

import pytest

from core.scope import ScopeError, ScopeManager


def test_exact_ip_ipv4_and_ipv6():
    scope = ScopeManager.from_target("10.10.10.5")
    assert scope.is_in_scope("10.10.10.5")
    assert not scope.is_in_scope("10.10.10.6")

    ipv6 = ScopeManager.from_target("2001:db8::10")
    assert ipv6.is_in_scope("https://[2001:db8::10]:8443/")


def test_cidr_and_url_target():
    scope = ScopeManager.from_target("https://example.com:8443/app")
    assert scope.is_in_scope("example.com")
    assert scope.is_in_scope("https://example.com:8443/other")
    assert not scope.is_in_scope("app.example.com")

    cidr = ScopeManager.from_target("10.10.10.0/24")
    assert cidr.is_in_scope("10.10.10.250")
    assert not cidr.is_in_scope("10.10.11.1")


def test_wildcard_domain_requires_subdomain():
    scope = ScopeManager()
    scope.add_authorized("*.example.com")
    assert scope.is_in_scope("app.example.com")
    assert not scope.is_in_scope("example.com")
    assert not scope.is_in_scope("example.com.evil.test")


def test_malformed_url_and_port_are_rejected():
    with pytest.raises(ScopeError):
        ScopeManager.from_target("https://example.com:notaport/path")
