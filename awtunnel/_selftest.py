"""Built-in offline self-test for awtunnel.

Exercises the real ingress-validation pipeline (YAML parsing, cloudflared
normalisation, shadowing detection, scheme-conflict detection, first-match-wins
route resolution, and fail-closed seal verification) with zero network calls
and zero third-party dependencies.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from . import _yaml
from ._seal import verify_rules_seal
from .rules import match_route, validate_rules


def run() -> int:
    """Run all built-in self-test checks. Returns 0 on pass, 1 on failure."""
    from .cli import from_cloudflared

    checks: list[tuple[str, bool]] = []

    def record(label: str, ok: bool) -> None:
        checks.append((label, ok))
        print(f"  {'PASS' if ok else 'FAIL'}  {label}")

    # 1. YAML load + cloudflared normalisation
    sample_yaml = (
        "routes:\n"
        "  - hostname: tunnel.example.com\n"
        "    path: ^/api/\n"
        "    service: https://api-origin:8443\n"
        "  - hostname: tunnel.example.com\n"
        "    service: http://web-origin:8080\n"
        "  - service: http_status:404\n"
    )
    doc = _yaml.load(sample_yaml)
    rules = from_cloudflared(doc)
    record(
        "yaml load + cloudflared normalisation",
        len(rules) == 2
        and rules[0]["path"] == "^/api/"
        and rules[1]["path"] == "^/",
    )

    # 2. Valid rules pass static validation
    valid_res = validate_rules(rules, resolve=False)
    record("valid rules pass validation", valid_res.ok and len(valid_res.findings) == 0)

    # 3. Shadowing detection catches broader rule above carve-out
    shadow_rules = [
        {"hostname": "tunnel.example.com", "path": "^/", "origin": "http://web-origin:8080"},
        {"hostname": "tunnel.example.com", "path": "^/api/", "origin": "https://api-origin:8443"},
    ]
    shadow_res = validate_rules(shadow_rules, resolve=False)
    record(
        "shadowing detection catches hidden carve-out",
        (not shadow_res.ok) and any(f.category == "SHADOWED" for f in shadow_res.findings),
    )

    # 4. Scheme-conflict detection catches http vs https on same host:port
    conflict_rules = [
        {"hostname": "a.example.com", "path": "^/", "origin": "http://shared-origin:8080"},
        {"hostname": "b.example.com", "path": "^/", "origin": "https://shared-origin:8080"},
    ]
    conflict_res = validate_rules(conflict_rules, resolve=False)
    record(
        "scheme-conflict detection catches http/https mismatch",
        (not conflict_res.ok)
        and any(f.category == "SCHEME_CONFLICT" for f in conflict_res.findings),
    )

    # 5. Route matching honours first-match-wins
    m_api = match_route(rules, "tunnel.example.com", "/api/v1/health")
    m_root = match_route(rules, "tunnel.example.com", "/index.html")
    m_miss = match_route(rules, "other.example.com", "/")
    record(
        "first-match-wins route resolution",
        m_api is not None
        and m_api[0] == 0
        and m_root is not None
        and m_root[0] == 1
        and m_miss is None,
    )

    # 6. Fail-closed seal check: unsealed passes; malformed adjacent awseal.json fails closed
    with tempfile.TemporaryDirectory(prefix="awtunnel-selftest-") as td:
        rules_file = Path(td) / "routes.yaml"
        rules_file.write_text(sample_yaml, encoding="utf-8")
        unsealed_rc, _ = verify_rules_seal(rules_file)
        (Path(td) / "awseal.json").write_text("{}", encoding="utf-8")
        bad_seal_rc, _ = verify_rules_seal(rules_file)
        record(
            "fail-closed seal verification",
            unsealed_rc == 0 and bad_seal_rc in (1, 2),
        )

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    all_ok = passed == total
    print(f"awtunnel self-test: {'PASS' if all_ok else 'FAIL'} ({passed}/{total})")
    return 0 if all_ok else 1
