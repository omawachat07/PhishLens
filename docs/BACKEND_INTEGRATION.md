# Backend Integration, Persistence & Release Readiness (Milestone M8)

## 1. System Pipeline Orchestration

The central coordinator is `PhishLensEngine` (`src/phishlens/core/orchestrator.py`), which connects the entire defensive pipeline:

```
[ Raw .eml / Bytes ]
         │
         ▼
[ IngestionService (M0/M1) ] ──────────► Parses RFC 5322 MIME & Extracts Bytes
         │
         ▼
[ HeaderForensicsAnalyzer (M2) ] ──────► Reconstructs Transit Hops & Analyzes Identity
         │
         ▼
[ AuthenticationEngine (M3) ] ─────────► Evaluates SPF, DKIM, DMARC (RFC 9989), ARC
         │
         ▼
[ URLAnalyzer (M4) ] ──────────────────► Safe URL Extraction, Lookalikes & Defanging
         │
         ▼
[ AttachmentAnalyzer (M5) ] ───────────► Sniffing, Macro Scan, Archive Bomb Defense
         │
         ▼
[ EnrichmentService (M6) ] ────────────► Consent-Gated External Intel (Observables Only)
         │
         ▼
[ DeterministicScoringEngine (M7) ] ───► Explainable Scoring & Bounded Assessment
         │
         ▼
[ InvestigationDatabase (M8) ] ────────► SQLite Persistence, Observables, & Case History
         │
         ▼
[ InvestigationReport (M7) ] ──────────► JSON, Markdown, & Sanitized Safe HTML
```

## 2. Persistence Architecture (`InvestigationDatabase`)

- **Database Engine**: Embedded SQLite3 with WAL mode and foreign key constraints enabled.
- **Security**: Strictly parameterized queries preventing SQL injection.
- **Relational Integrity**:
  - `investigations`: Master case record storing message metadata, SHA-256, overall risk score, verdict, confidence, and full report JSON.
  - `findings`: Child table recording individual forensic findings (`finding_id`, `category`, `severity`, `confidence`, `score_impact`) with `CASCADE DELETE`.
  - `observables`: Child table tracking extracted public hashes, URLs, and IP addresses.

## 3. Security Boundary Guarantees

1. **Zero-Execution Principle**: No email attachment or parsed script is ever launched, executed in a subshell, or evaluated by host runtimes.
2. **Defensive Resource Bounding**: Zip bomb ratios (>100:1) and entry counts (>100) are enforced before memory expansion.
3. **Strict Offline Mode**: In offline mode, external network calls (DNS and threat intelligence) are completely substituted with local in-memory resolvers.
4. **Zero XSS in Reporting**: HTML exports escape user-controlled text and contain **zero active JavaScript** or external web resources.
