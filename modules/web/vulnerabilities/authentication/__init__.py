"""
Silversurf authentication security assessment module.

Provides structured analysis of authentication mechanisms, login
behavior, account enumeration indicators, session handling, MFA,
password-reset workflows, and related authentication controls.

Detection results are investigative leads until independently
validated. Automated checks must remain low-volume, scoped, and
authorized.
"""

from .detector import AuthenticationDetector
from .response_analysis import AuthenticationResponseAnalyzer
from .session_analysis import AuthenticationSessionAnalyzer

__all__ = [
    "AuthenticationDetector",
    "AuthenticationResponseAnalyzer",
    "AuthenticationSessionAnalyzer",
]