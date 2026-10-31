# Deployment & Operation Guide

## 1. Prerequisites
- Python 3.11+
- Virtual environment recommended

## 2. Installation
```bash
git clone <repo_url>
cd "PhishLens Project"
pip install -e .
```

## 3. CLI Operation

### Single Email Investigation
```bash
phishlens analyze sample.eml --format text
phishlens analyze sample.eml --format html -o case_report.html
phishlens analyze sample.eml --format json -o case_report.json
```

### Offline Analysis
```bash
phishlens analyze sample.eml --offline
```

### Threat Intelligence Enrichment (Consent Required)
```bash
export VT_API_KEY="your_api_key_here"
phishlens analyze sample.eml --consent
```

### Stored Case Management
```bash
phishlens cases --limit 25
phishlens stats
```

## 4. SOC Web Interface (Milestone M9)
```bash
streamlit run src/phishlens/ui/app.py
```
