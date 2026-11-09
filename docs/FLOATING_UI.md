# PhishLens — Floating UI Integration Guide

## 1. Executive Summary

PhishLens integrates the official **Floating UI** (`@floating-ui/dom` v1.8.0) library into its Streamlit SOC investigation workbench. Floating UI provides precise anchor positioning, viewport collision avoidance, dynamic repositioning on scroll/resize, and accessible interactions for defensive email and URL forensics.

This integration delivers floating surfaces across PhishLens without altering the deterministic Python forensic engine, without migrating to React, and without clipping inside Streamlit containers.

---

## 2. Library & Dependencies

- **Upstream Project:** [Floating UI GitHub](https://github.com/floating-ui/floating-ui)
- **Documentation:** [Floating UI Documentation](https://floating-ui.com/docs/getting-started)
- **Vendored Package:** `@floating-ui/dom@1.8.0` (packaged with `@floating-ui/core@1.8.0`)
- **Bundle File:** `src/phishlens/ui/assets/floating-ui.dom.min.js` (22 KB, zero external dependencies)
- **Coordinator Script:** `src/phishlens/ui/assets/phishlens-floating.js`
- **Theme Stylesheet:** `src/phishlens/ui/assets/phishlens-floating.css`
- **Python Interface:** `src/phishlens/ui/floating.py`

---

## 3. Architecture & Container Clipping Mitigation

### The Streamlit Clipping Challenge
Standard Streamlit containers (e.g. `st.container`, `st.columns`, `st.dataframe`, and `.soc-card` elements) apply `overflow: hidden` or `overflow: auto`. When a standard CSS tooltip or popover renders within one of these cards, its edges are clipped when near container boundaries.

### The PhishLens Solution: Portal Projection
PhishLens avoids clipping by projecting all floating panels into a fixed portal element attached directly to `document.body`:

```html
<!-- Automatically created on targetDoc.body -->
<div id="phishlens-floating-portal" style="position: fixed; z-index: 999999; pointer-events: none;">
    <!-- Active popovers, tooltips, and floating intelligence sheets render here -->
</div>
```

All floating elements within the portal have `pointer-events: auto` and are positioned via absolute coordinates computed dynamically by `FloatingUIDOM.computePosition()`.

### Same-Origin Streamlit Bridge
Streamlit renders custom HTML through `st.components.v1.html` or `st.markdown`. When executed from within Streamlit's iframe context, the coordinator detects `window.parent`:

```javascript
const targetDoc = typeof window.parent !== 'undefined' && window.parent.document ? window.parent.document : document;
const targetWin = typeof window.parent !== 'undefined' && window.parent ? window.parent : window;
```

Because both parent and iframe share origin (`http://localhost:8501`), the coordinator accesses `targetDoc.head` and `targetDoc.body` without cross-origin friction.

### Streamlit Rerun Resilience
Streamlit reruns the Python script on every user interaction, rewriting parts of the DOM. To prevent lost listeners or duplicate binding thrashing:
1. **Singleton Coordinator Guard:** `targetWin.__phishlensFloatingUI` ensures only one instance of the coordinator runs.
2. **Debounced `MutationObserver`:** Observes `targetDoc.body` child list modifications with a 60 ms debounce window, auto-binding newly mounted triggers without CPU spikes.
3. **Trigger De-duplication Flags:** Triggers receive `data-floating-bound-...="true"` markers after binding, preventing duplicate event listeners.

---

## 4. Positioning & Middleware Pipeline

All floating surfaces leverage Floating UI's middleware stack:

```javascript
const middleware = [
    F.offset(8),
    F.flip({ fallbackPlacements: ['top', 'bottom', 'right', 'left'] }),
    F.shift({ padding: 12 }),
];

if (showArrow) {
    middleware.push(F.arrow({ element: arrowEl }));
}
```

- **`offset(8)`:** Maintains a clean 8 px separation gap between the anchor trigger and the floating panel.
- **`flip()`:** Automatically flips the floating panel to the opposite axis if boundary overflow occurs near the viewport edges.
- **`shift({ padding: 12 })`:** Slides the panel along its axis to prevent overflowing past screen boundaries, keeping a 12 px margin from all viewport edges.
- **`arrow({ element })`:** Computes dynamic translation offsets for the directional indicator arrow.
- **`autoUpdate()`:** Continuously repositions the floating element during document scrolling, window resizing, or layout shifts.

---

## 5. Floating Surface Use Cases

### 1. Smart Risk Score Breakdown Badge
- **Location:** Case dossier banner in `Investigation Deep-Dive`.
- **Function:** Interactive badge showing categorical score additions (`Headers`, `Auth`, `URLs/Domains`, `Attachments`, `Reputation`) in a clamped `/100` forensic model.
- **Python API:** `render_risk_score_smart_badge(score, breakdown)`

### 2. URL Intelligence Detail Panels
- **Locations:** `Investigation Deep-Dive` (URLs tab) & `URL Investigation` (Standalone Scanner).
- **Function:** Anchored card presenting normalized URL, registrable domain, scheme, port, IP literal status, lookalike brand match details, and triggered detections.
- **Python API:** `render_floating_url_trigger(raw_url, meta, label)`

### 3. Forensic Evidence Dossier Popovers
- **Location:** Discovered findings section in `Investigation Deep-Dive`.
- **Function:** Anchored evidence inspector displaying structured rule matches, observed tokens, and a one-click **"📋 Copy Evidence JSON"** action.
- **Python API:** `render_floating_evidence_trigger(finding_id, evidence, label)`

### 4. Smart Tooltips
- **Locations:** Authentication cards (SPF, DKIM, DMARC), risk score labels, and table headers.
- **Function:** Contextual explanations of RFC specifications and SOC definitions on hover/focus.
- **Python API:** `render_smart_tooltip(text, tooltip, placement, is_html)`

### 5. Contextual Popovers
- **Function:** General-purpose anchored dialogs for detailed forensic telemetry and diagnostic outputs.
- **Python API:** `render_contextual_popover(trigger_html, title, content_html)`

---

## 6. Accessibility & Keyboard Navigation (WCAG 2.1 AA)

- **ARIA Semantics:**
  - Tooltips assign `role="tooltip"`.
  - Popovers assign `role="dialog"` with `aria-haspopup="dialog"`.
  - Triggers toggle `aria-expanded="true"` / `aria-expanded="false"`.
- **Keyboard Triggers:** Triggers accept `tabindex="0"` and activate on both `Enter` and `Space`.
- **Dismissal & Focus Restoration:**
  - Pressing `Escape` closes any open tooltip or popover immediately.
  - On `Escape` dismissal, keyboard focus is restored to the initiating trigger element.
- **Outside Click Dismissal:** Clicking anywhere outside the active panel and its trigger closes the panel.

---

## 7. Midnight Violet Theme Design Tokens

All floating panels follow PhishLens's Midnight Violet security theme:

| Element | Background | Border | Glow / Accent |
| :--- | :--- | :--- | :--- |
| **Root Canvas** | `#0B0B14` | — | — |
| **Base Panels** | `#171525` | `#302B45` | Subtle Glassmorphism (blur: 16px) |
| **Elevated Surfaces** | `#201C32` | `#4E466E` | `rgba(167, 139, 250, 0.12)` |
| **Primary Violet** | `#A78BFA` | `#8B5CF6` | Highlights & Active Controls |
| **Accent Pink** | `#F472B6` | `#FB7185` | High-Risk Indicators & Lookalike Flags |
| **Info Cyan** | `#38BDF8` | `#0284C7` | Observables & Protocol Chips |

---

## 8. Verification & Test Suite

The Floating UI subsystem is verified by automated unit and integration tests:

```powershell
$env:PYTHONPATH="src;."
python -m pytest tests/unit/test_floating_ui.py -v
```

### Covered Test Cases:
1. `test_get_floating_assets`: Validates vendor bundles, CSS rules, and JS coordinator presence.
2. `test_render_smart_tooltip_plain_text`: Checks escaping and positioning attributes.
3. `test_render_smart_tooltip_html`: Verifies HTML-enabled tooltips.
4. `test_render_risk_score_smart_badge`: Validates score breakdown formatting.
5. `test_render_risk_score_smart_badge_empty_breakdown`: Verifies fallback handling.
6. `test_render_floating_url_trigger`: Ensures JSON serialization and label truncation.
7. `test_render_floating_evidence_trigger`: Checks structured evidence JSON payload.
8. `test_render_contextual_popover`: Tests dialog attributes and wrapper markup.
9. `test_apptest_floating_ui_injection_on_startup`: Validates clean injection in Streamlit `AppTest`.
10. `test_apptest_investigation_view_floating_triggers`: Confirms deep-dive triggers render without errors.
11. `test_apptest_url_investigation_floating_trigger`: Confirms interactive URL scanner triggers render without errors.
