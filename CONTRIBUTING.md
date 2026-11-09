# Contributing to PhishLens

Thank you for your interest in contributing to **PhishLens**!
PhishLens is an open-source, privacy-first cybersecurity workbench designed for investigating suspicious emails, analyzing URLs and domains, and inspecting file hashes.

---

## 1. Code of Conduct & Core Principles

All contributors must respect our foundational architectural principles:
1. **Offline-First & Local Containment**: Analysis must operate safely offline by default. Never add un-gated network queries.
2. **Zero-Execution Safety**: Payloads and attachments must be inspected purely as passive byte arrays in memory. Never spawn subprocesses or execute untrusted files.
3. **Analyst Consent Gate**: Outbound lookups to threat intelligence providers require explicit, user-initiated consent. Never upload raw email bodies, attachments, or employee names.
4. **Deterministic & Explainable**: Detection logic must produce explainable findings and auditable evidence dossiers, not unexplainable black-box scores.

---

## 2. Development Setup

### Prerequisites
- Python 3.11, 3.12, 3.13, or 3.14
- Git

### Installation
```bash
# Clone the repository
git clone https://github.com/omawachat07/PhishLens.git
cd PhishLens

# Create and activate a virtual environment
python -m venv .venv
# On Windows:
.venv\Scripts\Activate.ps1
# On Linux/macOS:
source .venv/bin/activate

# Install package with all development and UI dependencies
pip install -e ".[dev,ui,enrichment]"
```

---

## 3. Running Tests and Quality Checks

Before submitting a Pull Request, ensure all quality gates pass:

```bash
# Run Ruff linting
python -m ruff check .

# Run Ruff formatting check
python -m ruff format --check .

# Run Mypy static type checking
python -m mypy src

# Run pytest unit and integration test suite
python -m pytest tests/unit/ -v
```

All 290+ tests must pass with zero errors and zero unsuppressed warnings.

---

## 4. Submitting Changes

1. **Create a Topic Branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```
2. **Follow Coding Standards**:
   - Write clear docstrings and preserve existing comments.
   - Use type annotations for all function arguments and returns.
   - Enforce line length $\le 100$ characters.
3. **Add Tests**:
   - Any new detector or parser must include unit tests in `tests/unit/`.
   - Never use real malicious files as fixtures; use synthetic or defanged fixtures.
4. **Open a Pull Request**:
   - Provide a clear description of the problem, implementation, and test verification.
