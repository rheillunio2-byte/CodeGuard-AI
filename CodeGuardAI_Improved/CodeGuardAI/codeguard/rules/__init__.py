"""Rule registry. Importing this package registers every built-in rule."""
from . import crypto, deserialization, execution, filesystem, injection, quality, secrets  # noqa: F401
from .base import REGISTRY, Hit, Rule, rule

__all__ = ["REGISTRY", "Hit", "Rule", "rule", "get_rule"]


def get_rule(rule_id: str):
    return next((r for r in REGISTRY if r.id == rule_id), None)
