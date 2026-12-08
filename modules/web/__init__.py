"""
Silversurf web security assessment package.

This package contains web application fingerprinting, attack-surface
mapping, shared parsing utilities, decision logic, and vulnerability-
specific assessment modules.

All web modules must reuse the shared core HTTP client, scope manager,
task execution system, evidence store, and finding store.

Importing this package must not initiate network requests, execute tests,
or modify the assessment environment.
"""

__all__ = [
    "orchestrator",
    "fingerprint",
    "surface_mapper",
]