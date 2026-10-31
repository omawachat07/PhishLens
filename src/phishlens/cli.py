"""
PhishLens Command Line Interface (Milestone M8).

Enables analysts to investigate emails, query case history, and export reports
from the terminal.
"""

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.enrichment.models import ConsentRecord
from phishlens.storage.database import InvestigationDatabase


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(
        prog="phishlens",
        description="PhishLens: Defensive email investigation and phishing analysis platform",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Analyze an email file (.eml)")
    analyze_parser.add_argument("file", help="Path to raw email file (.eml)")
    analyze_parser.add_argument(
        "--format",
        choices=["text", "json", "markdown", "html"],
        default="text",
        help="Output report format (default: text)",
    )
    analyze_parser.add_argument("--output", "-o", help="Write report deliverable to file")
    analyze_parser.add_argument(
        "--consent",
        action="store_true",
        help="Grant explicit consent for outbound reputation intelligence queries",
    )
    analyze_parser.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Force complete offline mode with mock DNS and no network access",
    )
    analyze_parser.add_argument(
        "--db",
        default="phishlens.db",
        help="Path to SQLite investigations database (default: phishlens.db)",
    )

    # Cases command
    cases_parser = subparsers.add_parser("cases", help="List stored investigation cases")
    cases_parser.add_argument("--limit", type=int, default=20, help="Max cases to show")
    cases_parser.add_argument("--db", default="phishlens.db", help="Path to SQLite database")

    # Stats command
    stats_parser = subparsers.add_parser("stats", help="Display platform investigation metrics")
    stats_parser.add_argument("--db", default="phishlens.db", help="Path to SQLite database")

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "analyze":
        return _handle_analyze(args)
    elif args.command == "cases":
        return _handle_cases(args)
    elif args.command == "stats":
        return _handle_stats(args)

    return 0


def _handle_analyze(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    if not file_path.is_file():
        sys.stderr.write(f"Error: Email file '{args.file}' not found.\n")
        return 1

    with open(file_path, "rb") as f:
        raw_eml = f.read()

    db = InvestigationDatabase(args.db)
    engine = PhishLensEngine(database=db, offline_mode=args.offline)

    consent = ConsentRecord(granted=True, analyst_id="cli_operator") if args.consent else None
    report = engine.analyze(raw_eml, consent=consent, save=True)

    if args.format == "json":
        content = report.to_json()
    elif args.format == "markdown":
        content = report.to_markdown()
    elif args.format == "html":
        content = report.to_html()
    else:
        score_str = (
            f"Risk Score: {report.summary.risk_score} / 100 "
            f"({report.summary.confidence.value} confidence)"
        )
        content = (
            f"=== PhishLens Case Deliverable: {report.case_id} ===\n"
            f"Subject:    {report.email.metadata.subject}\n"
            f"From:       {report.email.metadata.from_header}\n"
            f"Verdict:    {report.summary.verdict.value}\n"
            f"{score_str}\n"
            f"Rationale:  {report.summary.justification}\n"
            f"Findings:   {len(report.findings)} anomalies identified\n"
        )

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Report successfully saved to '{args.output}'.")
    else:
        print(content)

    return 0


def _handle_cases(args: argparse.Namespace) -> int:
    db = InvestigationDatabase(args.db)
    cases = db.list_investigations(limit=args.limit)
    if not cases:
        print("No stored investigations found.")
        return 0

    print(f"{'Case ID':<16} {'Verdict':<18} {'Score':<8} {'Subject':<35} {'Created At'}")
    print("-" * 95)
    for c in cases:
        subj = (c["subject"] or "")[:32]
        row_str = (
            f"{c['case_id']:<16} {c['verdict']:<18} {c['risk_score']:<8.1f} "
            f"{subj:<35} {c['created_at']}"
        )
        print(row_str)
    return 0


def _handle_stats(args: argparse.Namespace) -> int:
    db = InvestigationDatabase(args.db)
    stats = db.get_statistics()
    print("=== PhishLens Investigation Statistics ===")
    print(f"Total Cases:        {stats['total_investigations']}")
    print(f"Average Risk Score: {stats['average_risk_score']} / 100")
    print("Verdict Breakdown:")
    for verdict, count in stats["verdict_distribution"].items():
        print(f"  - {verdict:<20}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
