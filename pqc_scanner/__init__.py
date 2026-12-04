"""pqc-scanner: scans a codebase for cryptography that will not survive a
quantum computer.

This file imports every per-language rule module so they register
themselves into pqc_scanner.rules.ALL_RULES on package import. It is edited
in place as rule modules land; nothing else should redefine ALL_RULES.
"""
from .rules import python_rules, js_rules, go_rules, java_rules, rust_rules  # noqa: F401
