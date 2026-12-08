"""
Silversurf web security decision engine.

Responsible for evaluating evidence-backed prerequisites, applying
detection rules, managing investigation branches, and coordinating
manual validation checkpoints.

The decision engine must not independently issue HTTP requests or
confirm vulnerabilities from heuristic matches alone.
"""