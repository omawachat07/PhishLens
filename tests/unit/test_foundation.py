"""
Foundation tests verifying Milestone M0 project structure, metadata, and packaging.
"""

import pathlib

import phishlens


def test_phishlens_metadata():
    """Verify package metadata constants established in M3."""
    assert phishlens.__version__ == "0.1.0.dev3"
    assert phishlens.__project__ == "PhishLens"
    assert phishlens.__project_number__ == "03"
    assert phishlens.__milestone__ == "M3"


def test_required_docs_exist(project_root: pathlib.Path):
    """Verify all mandatory specification, architecture, and forensic documents exist."""
    required_docs = [
        "README.md",
        "docs/PROJECT_SPEC.md",
        "docs/ARCHITECTURE.md",
        "docs/THREAT_MODEL.md",
        "docs/EMAIL_AUTHENTICATION.md",
        "docs/DETECTION_RULES.md",
        "docs/ACCEPTANCE_TESTS.md",
        "docs/PRIVACY.md",
        "docs/IMPLEMENTATION_PLAN.md",
        "docs/HEADER_FORENSICS.md",
        "docs/ROUTE_RECONSTRUCTION.md",
        "docs/SPF_ANALYSIS.md",
        "docs/DKIM_VERIFICATION.md",
        "docs/DMARC_EVALUATION.md",
        "docs/ARC_ANALYSIS.md",
        "docs/DNS_SECURITY.md",
    ]
    for rel_path in required_docs:
        doc_path = project_root / rel_path
        assert doc_path.exists(), f"Missing required document: {rel_path}"
        assert doc_path.stat().st_size > 100, f"Document is too small/empty: {rel_path}"


def test_config_template_exists(project_root: pathlib.Path):
    """Verify default safety and engine configuration template exists."""
    config_file = project_root / "config" / "phishlens.default.yaml"
    assert config_file.exists(), "Missing config/phishlens.default.yaml"
    assert config_file.stat().st_size > 0
