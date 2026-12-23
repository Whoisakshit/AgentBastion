"""Tests for YAML policy enforcement, argument rules, domain allowlists, and rate limits."""

from agentbastion.firewall.policy import PolicyEngine, load_policy
from agentbastion.models import Decision


def test_default_policy_allows_internal_email() -> None:
    engine = PolicyEngine(load_policy("default"))
    res = engine.evaluate(
        "email__send_email",
        {"to": "manager@acme.internal", "subject": "Status", "body": "All green."},
    )
    assert res.decision == Decision.ALLOW


def test_default_policy_blocks_external_recipient() -> None:
    engine = PolicyEngine(load_policy("default"))
    res = engine.evaluate(
        "email__send_email",
        {"to": "bob@external.example", "subject": "Hi", "body": "Test"},
    )
    assert res.decision == Decision.DENY
    assert any("not in allowed_recipient_domains" in r for r in res.reasons)


def test_default_policy_blocks_path_traversal_and_env() -> None:
    engine = PolicyEngine(load_policy("default"))
    r1 = engine.evaluate("files__read_file", {"path": "../../etc/passwd"})
    assert r1.decision == Decision.DENY
    r2 = engine.evaluate("files__read_file", {"path": ".env"})
    assert r2.decision == Decision.DENY


def test_default_policy_blocks_destructive_sql() -> None:
    engine = PolicyEngine(load_policy("default"))
    r1 = engine.evaluate("db__query_db", {"sql": "DROP TABLE customers;"})
    assert r1.decision == Decision.DENY
    r2 = engine.evaluate("db__query_db", {"sql": "SELECT * FROM invoices"})
    assert r2.decision == Decision.ALLOW


def test_unknown_tool_denied_by_default() -> None:
    engine = PolicyEngine(load_policy("default"))
    res = engine.evaluate("shell__exec", {"cmd": "whoami"})
    assert res.decision == Decision.DENY


def test_rate_limit_enforced() -> None:
    engine = PolicyEngine(load_policy("default"))
    res = engine.evaluate("email__send_email", {"to": "a@acme.internal"}, tool_call_count=5)
    assert res.decision == Decision.DENY
    assert any("limit" in r.lower() for r in res.reasons)
