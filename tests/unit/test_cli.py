"""
Unit tests for PhishLens CLI interface (Milestone M8).
"""

from pathlib import Path

from phishlens.cli import main

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures" / "synthetic"


def test_cli_help(capsys):
    """Verify CLI prints help when invoked without arguments."""
    rc = main([])
    assert rc == 0
    captured = capsys.readouterr()
    assert "usage: phishlens" in captured.out.lower()


def test_cli_analyze_command(capsys, tmp_path):
    """Verify CLI analyze command produces output and saves report."""
    eml_file = FIXTURES_DIR / "e2e_benign_internal.eml"
    db_file = tmp_path / "test.db"
    out_html = tmp_path / "report.html"

    rc = main(
        [
            "analyze",
            str(eml_file),
            "--format",
            "html",
            "--output",
            str(out_html),
            "--offline",
            "--db",
            str(db_file),
        ]
    )
    assert rc == 0
    assert out_html.is_file()
    content = out_html.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content


def test_cli_cases_and_stats_commands(capsys, tmp_path):
    """Verify CLI cases and stats listing commands."""
    eml_file = FIXTURES_DIR / "e2e_benign_internal.eml"
    db_file = tmp_path / "test.db"

    # Analyze once
    main(["analyze", str(eml_file), "--offline", "--db", str(db_file)])

    # List cases
    rc_cases = main(["cases", "--db", str(db_file)])
    assert rc_cases == 0

    # Show stats
    rc_stats = main(["stats", "--db", str(db_file)])
    assert rc_stats == 0
    captured = capsys.readouterr()
    assert "Total Cases:" in captured.out
