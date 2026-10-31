# Synthetic Test Fixtures

All email samples used in PhishLens test suites MUST be strictly synthetic.

## Safety Principles
- Never commit real customer, employee, or corporate emails.
- Never commit active live malware, exploits, or un-neutered weaponized payloads.
- All domains in synthetic fixtures should use reserved domains:
  - `example.com`, `example.org`, `example.net` (RFC 2606)
  - `test`, `invalid`, `localhost`
  - Synthetic test lookalikes strictly configured for mock environments (e.g., `examp1e.com`, `micros0ft.test`).
- Any simulated attachments must be harmless mock text or byte streams.
