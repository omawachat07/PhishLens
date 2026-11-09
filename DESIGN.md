# PhishLens Design System & Visual Specification

**Product Name:** PhishLens  
**Description:** Email & Threat Intelligence Workbench  
**Identity:** Deliberate, technical, human-crafted defensive cybersecurity workbench. Calm, rigorous, transparent, and uncluttered.  

This design specification establishes the visual language, design tokens, typography, component behaviors, and layout principles for PhishLens. It rejects generic AI-generated design patterns (such as cartoon emojis, neon violet/cyan gradients, artificial glow effects, and bloated marketing jargon) in favor of crisp editorial hierarchy, restrained color semantics, and precise forensic detail.

---

## 1. Brand Identity & Personality

- **Personality:** Professional, trustworthy, analytical, technically rigorous, calm under pressure.
- **Audience:** Everyday users seeking clarity on suspicious messages, learners studying email security protocols, and security analysts inspecting forensic evidence.
- **Visual Stance:** Serious investigative utility, reminiscent of tools like Datadog, Linear, Sentry, and GitHub Security Advisories. Not a gamified "hacker terminal" or an AI chatbot wrapper.

---

## 2. Color Tokens

### 2.1 Core Neutral & Surface Palette

| Token | Hex | Role & Usage |
|---|---|---|
| `--color-canvas-bg` | `#F4F6F5` | Main application background (soft sage-grey, low eye fatigue) |
| `--color-surface-primary` | `#FFFFFF` | Primary content cards, panels, containers, modals |
| `--color-surface-secondary` | `#EEF2F1` | Subtle container backgrounds, code blocks, inactive tabs |
| `--color-surface-elevated` | `#FFFFFF` | Popovers, Floating UI panels, dropdown menus |
| `--color-sidebar-bg` | `#172B3A` | Sidebar background (deep navy slate) |
| `--color-sidebar-elevated` | `#203C4D` | Sidebar navigation hover and active surfaces |
| `--color-border-subtle` | `#DDE4E5` | 1px clean card and table borders |
| `--color-border-divider` | `#E8EDEC` | Hairline dividers and section separators |
| `--color-text-primary` | `#1D2935` | Primary body text and titles (high contrast slate) |
| `--color-text-secondary` | `#657481` | Secondary descriptions, subheadings, metadata |
| `--color-text-muted` | `#84919B` | Captions, timestamps, disabled indicators |

### 2.2 Interactive Brand Accent

| Token | Hex | Role & Usage |
|---|---|---|
| `--color-brand-primary` | `#176B67` | Primary buttons, active tab indicators, key focus rings |
| `--color-brand-hover` | `#125653` | Primary button hover and interactive press state |
| `--color-brand-subtle` | `#E6F0EF` | Light teal surface tint for selected states and focus highlights |

### 2.3 Semantic Security Status Palette

Security colors follow strict functional semantics. Red indicates verifiable maliciousness or critical failure; amber indicates caution or missing alignment; green indicates verified protocol compliance (never a blanket claim that an email is safe).

| Status Token | Hex | Badge Background | Meaning |
|---|---|---|---|
| `--status-critical` | `#8F2929` | `rgba(143, 41, 41, 0.10)` | Critical threat / Exploit payload |
| `--status-high` | `#B54747` | `rgba(181, 71, 71, 0.10)` | Likely Phishing / Authentication Permfail |
| `--status-suspicious`| `#A36B18` | `rgba(163, 107, 24, 0.10)` | Suspicious / Lookalike / Quarantine |
| `--status-inconclusive`| `#28658A`| `rgba(40, 101, 138, 0.10)`| Insufficient Evidence / Offline Hold |
| `--status-positive` | `#28745B` | `rgba(40, 116, 91, 0.10)` | Likely Legitimate / Pass / Aligned |
| `--status-neutral` | `#64748B` | `rgba(100, 116, 139, 0.10)`| Informational / Unsigned / Neutral |

---

## 3. Typography Hierarchy

PhishLens uses clean, accessible sans-serif typography for UI prose and a dedicated monospace font for technical observables.

- **Interface Font Family:** `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`
- **Monospace Font Family:** `ui-monospace, "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace`

| Level | Size | Weight | Line Height | Usage |
|---|---|---|---|---|
| Page Title | 26px | 700 (Bold) | 1.25 | Primary view header |
| Section Title | 18px | 600 (Semibold) | 1.35 | Major content sections |
| Card Title | 14px | 600 (Semibold) | 1.40 | Metric card headers, panel headers |
| Body Text | 14px | 400 (Regular) | 1.50 | Standard descriptions and forensic commentary |
| Secondary / Caption | 12px | 500 (Medium) | 1.40 | Timestamps, denominators, field labels |
| Technical Code | 13px | 400 (Monospace)| 1.45 | Hashes, URLs, IP addresses, MIME headers |

---

## 4. Icon System (Lucide-Compatible SVG Guidelines)

- **Philosophy:** No decorative emojis (e.g., 🚀, 🔬, 🛡️, 🚨, 🔑). Icons appear only when they convey functional category or meaningful action.
- **Stroke & Geometry:** 1.75px to 2.0px clean geometric stroke, 24px coordinate grid, rendered at 16px to 18px.
- **Color:** Inherits current text color or semantic status color.

| Context | Icon Token | Functional Meaning |
|---|---|---|
| Overview | `layout-dashboard` | Analytical telemetry and metric overview |
| Email Ingestion | `mail` | RFC 5322 parsing and message investigation |
| URL Scanner | `link` | Static URL and domain heuristics |
| Hash Lookup | `file-search` | Cryptographic digests and file signatures |
| Deep-Dive | `search` | Multi-evidence forensic inspection |
| Detection Lab | `list-checks` | Rule lifecycle and test harness replay |
| Case History | `history` | Persistent investigation audit log |
| Exports | `download` | Structured JSON, STIX 2.1, and markdown exports |
| Intelligence | `network` | Passive brand watchlists and reputation cache |
| Privacy | `shield-check` | Defensive safety guarantees and containment |
| Verified / Pass | `check` | Protocol alignment confirmed |
| Failed / Threat | `alert-triangle` / `x` | Protocol violation or threat detection |

---

## 5. Spacing, Radii & Elevations

- **Base Spacing Grid:** 4px / 8px / 12px / 16px / 24px / 32px.
- **Border Radii:**
  - `4px`: Badges, status pills, inline tags.
  - `6px`: Input fields, buttons, table containers.
  - `8px`: Primary content cards, Floating UI popovers, metric cards.
  - `12px`: Large section containers.
- **Shadows & Elevation:**
  - `--shadow-card`: `0 1px 3px rgba(23, 43, 58, 0.05), 0 1px 2px rgba(23, 43, 58, 0.03)`
  - `--shadow-card-hover`: `0 4px 6px -1px rgba(23, 43, 58, 0.08), 0 2px 4px -1px rgba(23, 43, 58, 0.04)`
  - `--shadow-popover`: `0 10px 15px -3px rgba(23, 43, 58, 0.12), 0 4px 6px -2px rgba(23, 43, 58, 0.06)`

---

## 6. Component Specifications

### 6.1 Metric KPI Cards
- Crisp `#FFFFFF` card with 1px border `#DDE4E5`.
- Label: 12px uppercase, letter-spacing `0.05em`, color `#657481`.
- Value: 24px bold, color `#1D2935`, tight single-line formatting (e.g., `10.0 / 100` never breaks across lines).
- Subtext: 12px regular `#84919B`, providing explicit sample counts or denominators (`N = 2 verified cases`).
- Status Badge: Positioned cleanly at top-right without overlapping card boundaries.

### 6.2 Verdict & Severity Status Pills
- Micro-pill design with 4px radius, 1px solid border, 10% opacity tinted background.
- Clean semantic typography: 11px bold, uppercase.
- SVG bullet or glyph indicator (`●`, `✓`, `✕`, `!`) instead of emoji icons.

### 6.3 Buttons & Form Controls
- **Primary Button:** Background `#176B67`, text `#FFFFFF`, radius 6px, font-weight 600, padding `8px 16px`. Hover `#125653`.
- **Secondary Button:** Background `#FFFFFF`, border `1px solid #DDE4E5`, text `#1D2935`. Hover `#EEF2F1`.
- **Inputs & Textareas:** Background `#FFFFFF`, border `1px solid #DDE4E5`, text `#1D2935`, focus ring `0 0 0 2px rgba(23, 107, 103, 0.20)`.

### 6.4 Sidebar Navigation
- Background `#172B3A`, text `#EEF2F1`.
- Selected navigation item: Subtle surface `#203C4D`, left border accent 3px solid `#176B67`, text `#FFFFFF`.
- Inactive items: Muted text `#84919B`, hover surface `rgba(255, 255, 255, 0.05)`.
- Brand header: Official PhishLens SVG logo and wordmark with subtitle `Email & Threat Intelligence Workbench`.

### 6.5 Floating UI Popovers & Tooltips
- Surface: Crisp `#FFFFFF` with `#DDE4E5` border and elevation shadow.
- Arrow: Seamless `#FFFFFF` triangle with matching border.
- Content: High contrast dark text `#1D2935`, monospace highlights for technical identifiers.

---

## 7. Streamlit Custom Theme Integration

Configured via `.streamlit/config.toml`:
```toml
[theme]
primaryColor = "#176B67"
backgroundColor = "#F4F6F5"
secondaryBackgroundColor = "#FFFFFF"
textColor = "#1D2935"
font = "sans serif"
```

Injected global CSS in `components.py` guarantees that native Streamlit widgets (buttons, radios, tabs, expanders, file uploaders) adopt the `#176B67` / `#F4F6F5` / `#1D2935` design tokens rather than default Streamlit coral red `#FF4B4B`.
