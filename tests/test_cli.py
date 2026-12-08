"""Test CLI subcommands and exit codes."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

import awtunnel
from awtunnel.cli import main


def test_validate_success(tmp_path):
    """Validate subcommand exits 0 on valid rules."""
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps([
        {"hostname": "localhost", "path": "^/v1", "origin": "http://localhost:8080"},
    ]))

    # Capture stdout/stderr isn't straightforward in this test, but we check exit code
    result = main([
        "validate",
        str(rules_file),
    ])
    assert result == 0


def test_validate_failure(tmp_path):
    """Validate subcommand exits 1 on invalid rules."""
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps([
        {"hostname": "api.example.com", "path": "^/", "origin": "http://gateway:8080"},
        {"hostname": "api.example.com", "path": "^/v1", "origin": "https://gateway:8080"},
    ]))

    result = main([
        "validate",
        str(rules_file),
    ])
    assert result == 1  # Scheme conflict detected


def test_validate_missing_file():
    """Validate exits 2 when file is not found."""
    result = main([
        "validate",
        "/nonexistent/path/rules.json",
    ])
    assert result == 2


def test_check_found(tmp_path):
    """Check subcommand exits 0 when rule is found."""
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps([
        {"hostname": "api.example.com", "path": "^/v1", "origin": "http://gateway:8080"},
    ]))

    result = main([
        "check",
        str(rules_file),
        "api.example.com",
        "^/v1",
    ])
    assert result == 0


def test_check_not_found(tmp_path):
    """Check subcommand exits 1 when rule is not found."""
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps([
        {"hostname": "api.example.com", "path": "^/v1", "origin": "http://gateway:8080"},
    ]))

    result = main([
        "check",
        str(rules_file),
        "api.example.com",
        "^/v2",
    ])
    assert result == 1


def test_check_missing_file():
    """Check exits 2 when file is not found."""
    result = main([
        "check",
        "/nonexistent/path/rules.json",
        "api.example.com",
        "^/v1",
    ])
    assert result == 2


def test_main_no_args():
    """Main with no arguments exits with error."""
    # This should error because required positional argument is missing.
    with pytest.raises(SystemExit):
        main([])


def test_validate_json_output(tmp_path, capsys):
    """Validate can output JSON format."""
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps([
        {"hostname": "api.example.com", "path": "^/", "origin": "http://gateway:8080"},
        {"hostname": "api.example.com", "path": "^/v1", "origin": "https://gateway:8080"},
    ]))

    result = main([
        "validate",
        str(rules_file),
        "--json",
    ])
    assert result == 1  # Should have findings


def test_version_flag(capsys):
    """--version prints the package version and exits 0."""
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert f"awtunnel {awtunnel.__version__}" in out


def test_version_short_flag(capsys):
    """-V prints the package version and exits 0."""
    with pytest.raises(SystemExit) as excinfo:
        main(["-V"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert awtunnel.__version__ in out


def test_self_test_flag(capsys):
    """--self-test runs built-in checks and returns 0."""
    rc = main(["--self-test"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "awtunnel self-test: PASS" in out


def test_doctor_self_test_delegates(capsys):
    """awtunnel._doctor --self-test delegates to _selftest.run()."""
    from awtunnel._doctor import main as doctor_main

    rc = doctor_main(["--self-test"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "awtunnel self-test: PASS" in out


def test_subprocess_version_and_self_test():
    """CLI module invocation supports --version and --self-test cleanly."""
    v = subprocess.run(
        [sys.executable, "-m", "awtunnel", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert v.returncode == 0
    assert awtunnel.__version__ in v.stdout

    st = subprocess.run(
        [sys.executable, "-m", "awtunnel", "--self-test"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert st.returncode == 0
    assert "awtunnel self-test: PASS" in st.stdout
