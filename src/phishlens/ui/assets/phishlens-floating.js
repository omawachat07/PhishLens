/**
 * PhishLens Floating UI Coordinator (Milestone M9).
 *
 * Implements accessible, collision-aware floating tooltips, popovers,
 * URL detail panels, evidence inspection sheets, and anchored dropdowns.
 * Integrates official @floating-ui/dom (v1.8.0).
 */

(function () {
    'use strict';

    // Target the main Streamlit document whether executing directly or from an iframe
    const targetDoc = typeof window.parent !== 'undefined' && window.parent.document ? window.parent.document : document;
    const targetWin = typeof window.parent !== 'undefined' && window.parent ? window.parent : window;

    // Guard: Initialize coordinator singleton on the target window only once
    if (targetWin.__phishlensFloatingUI && targetWin.__phishlensFloatingUI.initialized) {
        targetWin.__phishlensFloatingUI.scanAndBindTriggers();
        return;
    }

    // Ensure FloatingUIDOM library is available
    const F = targetWin.FloatingUIDOM;
    if (!F) {
        console.warn('[PhishLens] FloatingUIDOM library not yet loaded in window.');
        return;
    }

    // Create or locate the top-level portal attached to document.body
    let portal = targetDoc.getElementById('phishlens-floating-portal');
    if (!portal) {
        portal = targetDoc.createElement('div');
        portal.id = 'phishlens-floating-portal';
        targetDoc.body.appendChild(portal);
    }

    // Active state tracker for single-instance floating panels and tooltips
    let activeFloating = null; // { trigger, panel, cleanup, type, onEscape }
    let activeTooltip = null;  // { trigger, tooltip, cleanup }

    /**
     * Compute position and anchor floating element with collision avoidance.
     */
    function attachFloating(trigger, floating, options = {}) {
        const {
            placement = 'top',
            offsetVal = 8,
            showArrow = true,
            matchWidth = false,
        } = options;

        const middleware = [
            F.offset(offsetVal),
            F.flip({ fallbackPlacements: ['top', 'bottom', 'right', 'left'] }),
            F.shift({ padding: 12 }),
        ];

        const arrowEl = floating.querySelector('.phishlens-floating-arrow');
        if (arrowEl && showArrow) {
            middleware.push(F.arrow({ element: arrowEl }));
        }

        if (matchWidth) {
            middleware.push(F.size({
                apply({ rects, elements }) {
                    Object.assign(elements.floating.style, {
                        width: `${rects.reference.width}px`,
                    });
                },
            }));
        }

        return F.autoUpdate(trigger, floating, () => {
            F.computePosition(trigger, floating, {
                placement,
                middleware,
            }).then(({ x, y, placement: finalPlacement, middlewareData }) => {
                Object.assign(floating.style, {
                    left: `${Math.round(x)}px`,
                    top: `${Math.round(y)}px`,
                });

                if (arrowEl && middlewareData.arrow) {
                    const { x: arrowX, y: arrowY } = middlewareData.arrow;
                    const staticSide = {
                        top: 'bottom',
                        right: 'left',
                        bottom: 'top',
                        left: 'right',
                    }[finalPlacement.split('-')[0]];

                    Object.assign(arrowEl.style, {
                        left: arrowX != null ? `${arrowX}px` : '',
                        top: arrowY != null ? `${arrowY}px` : '',
                        right: '',
                        bottom: '',
                        [staticSide]: '-5px',
                    });
                }
            });
        });
    }

    /**
     * Close the currently active popover or panel.
     */
    function closeActiveFloating() {
        if (!activeFloating) return;

        const { trigger, panel, cleanup } = activeFloating;
        if (cleanup) cleanup();

        panel.classList.remove('phishlens-floating-visible');
        if (trigger) {
            trigger.setAttribute('aria-expanded', 'false');
        }

        setTimeout(() => {
            if (panel.parentNode) {
                panel.parentNode.removeChild(panel);
            }
        }, 150);

        activeFloating = null;
    }

    /**
     * Close active tooltip.
     */
    function closeActiveTooltip() {
        if (!activeTooltip) return;

        const { tooltip, cleanup } = activeTooltip;
        if (cleanup) cleanup();

        tooltip.classList.remove('phishlens-floating-visible');
        setTimeout(() => {
            if (tooltip.parentNode) {
                tooltip.parentNode.removeChild(tooltip);
            }
        }, 150);

        activeTooltip = null;
    }

    /**
     * Show a Smart Tooltip anchored to trigger.
     */
    function showTooltip(trigger, content, isHtml = false) {
        closeActiveTooltip();

        const tooltip = targetDoc.createElement('div');
        tooltip.className = 'phishlens-floating phishlens-floating-tooltip';
        tooltip.setAttribute('role', 'tooltip');

        const arrow = targetDoc.createElement('div');
        arrow.className = 'phishlens-floating-arrow';
        tooltip.appendChild(arrow);

        const body = targetDoc.createElement('div');
        if (isHtml) {
            body.innerHTML = content;
        } else {
            body.textContent = content;
        }
        tooltip.appendChild(body);

        portal.appendChild(tooltip);

        const cleanup = attachFloating(trigger, tooltip, {
            placement: trigger.dataset.tooltipPlacement || 'top',
            offsetVal: 6,
            showArrow: true,
        });

        // Trigger animation
        requestAnimationFrame(() => {
            tooltip.classList.add('phishlens-floating-visible');
        });

        activeTooltip = { trigger, tooltip, cleanup };
    }

    /**
     * Show an interactive Popover anchored to trigger.
     */
    function showPopover(trigger, title, contentHtml, options = {}) {
        if (activeFloating && activeFloating.trigger === trigger) {
            closeActiveFloating();
            return;
        }

        closeActiveFloating();

        const popover = targetDoc.createElement('div');
        popover.className = `phishlens-floating ${options.customClass || 'phishlens-floating-popover'}`;
        popover.setAttribute('role', 'dialog');
        popover.setAttribute('aria-modal', 'false');

        const arrow = targetDoc.createElement('div');
        arrow.className = 'phishlens-floating-arrow';
        popover.appendChild(arrow);

        // Header with title and close button
        const header = targetDoc.createElement('div');
        header.style.cssText = 'display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; border-bottom: 1px solid #302B45; padding-bottom: 8px;';
        
        const titleEl = targetDoc.createElement('div');
        titleEl.style.cssText = 'color: #A78BFA; font-weight: 700; font-size: 0.9rem;';
        titleEl.innerHTML = title;
        header.appendChild(titleEl);

        const closeBtn = targetDoc.createElement('button');
        closeBtn.innerHTML = '✕';
        closeBtn.style.cssText = 'background: transparent; border: none; color: #94A3B8; font-size: 1rem; cursor: pointer; padding: 2px 6px; border-radius: 4px;';
        closeBtn.setAttribute('aria-label', 'Close');
        closeBtn.addEventListener('click', closeActiveFloating);
        closeBtn.addEventListener('mouseenter', () => { closeBtn.style.color = '#FB7185'; });
        closeBtn.addEventListener('mouseleave', () => { closeBtn.style.color = '#94A3B8'; });
        header.appendChild(closeBtn);

        popover.appendChild(header);

        const bodyEl = targetDoc.createElement('div');
        bodyEl.innerHTML = contentHtml;
        popover.appendChild(bodyEl);

        portal.appendChild(popover);

        const cleanup = attachFloating(trigger, popover, {
            placement: options.placement || 'bottom-start',
            offsetVal: 10,
            showArrow: true,
        });

        trigger.setAttribute('aria-expanded', 'true');

        requestAnimationFrame(() => {
            popover.classList.add('phishlens-floating-visible');
        });

        activeFloating = {
            trigger,
            panel: popover,
            cleanup,
            type: 'popover',
        };
    }

    /**
     * Show Floating URL Intelligence Detail Panel.
     */
    function showUrlDetailPanel(trigger, urlMeta) {
        if (activeFloating && activeFloating.trigger === trigger) {
            closeActiveFloating();
            return;
        }

        closeActiveFloating();

        let meta = {};
        try {
            meta = typeof urlMeta === 'string' ? JSON.parse(urlMeta) : urlMeta;
        } catch (e) {
            meta = { url: urlMeta };
        }

        const title = `<span style="margin-right: 6px;">🔗</span>URL Forensic Intelligence`;
        const contentHtml = `
            <div style="font-size: 0.78rem; line-height: 1.5;">
                <div style="margin-bottom: 10px;">
                    <div style="color: #94A3B8; font-size: 0.72rem; text-transform: uppercase;">Normalized / Defanged URL:</div>
                    <code style="display: block; padding: 6px 8px; margin-top: 2px; word-break: break-all;">${meta.url || meta.normalized_url || '(none)'}</code>
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 12px;">
                    <div style="background: #11111D; border: 1px solid #302B45; border-radius: 6px; padding: 8px;">
                        <span style="color: #94A3B8; font-size: 0.7rem;">Hostname / Host:</span>
                        <div style="font-weight: 700; color: #38BDF8; word-break: break-all;">${meta.hostname || meta.host || '-'}</div>
                    </div>
                    <div style="background: #11111D; border: 1px solid #302B45; border-radius: 6px; padding: 8px;">
                        <span style="color: #94A3B8; font-size: 0.7rem;">Registrable Domain:</span>
                        <div style="font-weight: 700; color: #F8FAFC; word-break: break-all;">${meta.registrable_domain || meta.domain || '-'}</div>
                    </div>
                    <div style="background: #11111D; border: 1px solid #302B45; border-radius: 6px; padding: 8px;">
                        <span style="color: #94A3B8; font-size: 0.7rem;">Scheme & Port:</span>
                        <div style="font-weight: 700; color: #A78BFA;">${(meta.scheme || 'HTTP').toUpperCase()}${meta.port ? ':' + meta.port : ''}</div>
                    </div>
                    <div style="background: #11111D; border: 1px solid #302B45; border-radius: 6px; padding: 8px;">
                        <span style="color: #94A3B8; font-size: 0.7rem;">IP Literal Host:</span>
                        <div style="font-weight: 700; color: ${meta.is_ip_literal ? '#FB7185' : '#34D399'};">${meta.is_ip_literal ? 'YES' : 'NO'}</div>
                    </div>
                </div>
                ${meta.is_lookalike ? `
                    <div style="background: rgba(251, 113, 133, 0.12); border: 1px solid #FB7185; border-radius: 6px; padding: 8px 10px; margin-bottom: 10px;">
                        <strong style="color: #FB7185;">🚨 Lookalike Impersonation:</strong> Matches brand <strong>${meta.lookalike_matched_brand || ''}</strong> (${meta.lookalike_match_type || 'combosquatting'}).
                    </div>
                ` : ''}
                ${meta.findings && meta.findings.length > 0 ? `
                    <div style="margin-top: 8px;">
                        <span style="color: #94A3B8; font-size: 0.72rem; text-transform: uppercase;">Associated Detections (${meta.findings.length}):</span>
                        <ul style="padding-left: 18px; margin: 4px 0 0 0; color: #F8FAFC;">
                            ${meta.findings.map(f => `<li style="margin-bottom: 2px;"><strong style="color: #F472B6;">[${f.severity || 'HIGH'}]</strong> ${f.title || f.finding_id}</li>`).join('')}
                        </ul>
                    </div>
                ` : '<div style="color: #34D399; font-size: 0.75rem;">✓ No critical anomalies flagged for this observable.</div>'}
            </div>
        `;

        showPopover(trigger, title, contentHtml, {
            customClass: 'phishlens-floating-url-panel',
            placement: 'bottom-start',
        });
    }

    /**
     * Show Floating Evidence Inspection Panel.
     */
    function showEvidencePanel(trigger, evidenceData) {
        if (activeFloating && activeFloating.trigger === trigger) {
            closeActiveFloating();
            return;
        }

        closeActiveFloating();

        let evList = [];
        try {
            evList = typeof evidenceData === 'string' ? JSON.parse(evidenceData) : evidenceData;
        } catch (e) {
            evList = [{ evidence: String(evidenceData) }];
        }

        const findingId = trigger.dataset.findingId || 'PL-FINDING';
        const title = `<span style="margin-right: 6px;">🔍</span>Evidence Dossier: ${findingId}`;

        let rowsHtml = '';
        if (Array.isArray(evList) && evList.length > 0) {
            rowsHtml = evList.map(item => {
                if (typeof item === 'object' && item !== null) {
                    const keys = Object.keys(item);
                    return `
                        <div style="background: #11111D; border: 1px solid #302B45; border-radius: 6px; padding: 8px 10px; margin-bottom: 6px;">
                            ${keys.map(k => `<div style="font-size: 0.75rem;"><strong style="color: #A78BFA;">${k}:</strong> <code class="break-words" style="color: #38BDF8;">${item[k]}</code></div>`).join('')}
                        </div>
                    `;
                }
                return `<div style="background: #11111D; border: 1px solid #302B45; border-radius: 6px; padding: 6px 10px; margin-bottom: 4px;"><code>${String(item)}</code></div>`;
            }).join('');
        } else {
            rowsHtml = '<div style="color: #94A3B8; font-size: 0.78rem;">No structured evidence items recorded.</div>';
        }

        const jsonStr = JSON.stringify(evList, null, 2);
        const contentHtml = `
            <div>
                <div style="margin-bottom: 10px;">
                    ${rowsHtml}
                </div>
                <div style="display: flex; justify-content: flex-end; margin-top: 10px;">
                    <button id="phishlens-copy-evidence-btn" style="background: rgba(139, 92, 246, 0.2); border: 1px solid #8B5CF6; color: #F8FAFC; border-radius: 6px; padding: 4px 10px; font-size: 0.75rem; cursor: pointer;">
                        📋 Copy Evidence JSON
                    </button>
                </div>
            </div>
        `;

        showPopover(trigger, title, contentHtml, {
            customClass: 'phishlens-floating-evidence-panel',
            placement: 'bottom-start',
        });

        // Attach copy button handler
        setTimeout(() => {
            const copyBtn = portal.querySelector('#phishlens-copy-evidence-btn');
            if (copyBtn) {
                copyBtn.addEventListener('click', () => {
                    navigator.clipboard.writeText(jsonStr).then(() => {
                        copyBtn.textContent = '✓ Copied to Clipboard!';
                        setTimeout(() => { copyBtn.textContent = '📋 Copy Evidence JSON'; }, 1500);
                    });
                });
            }
        }, 50);
    }

    /**
     * Scan the DOM and bind floating triggers once without duplicates.
     */
    function scanAndBindTriggers() {
        // 1. Smart Tooltip Triggers
        const tooltipTriggers = targetDoc.querySelectorAll('[data-floating-tooltip], [data-floating-tooltip-html]');
        tooltipTriggers.forEach(el => {
            if (el.dataset.floatingBoundTooltip) return;
            el.dataset.floatingBoundTooltip = 'true';
            el.classList.add('floating-trigger');

            const isHtml = el.hasAttribute('data-floating-tooltip-html');
            const getContent = () => isHtml ? el.getAttribute('data-floating-tooltip-html') : el.getAttribute('data-floating-tooltip');

            el.addEventListener('mouseenter', () => showTooltip(el, getContent(), isHtml));
            el.addEventListener('mouseleave', closeActiveTooltip);
            el.addEventListener('focusin', () => showTooltip(el, getContent(), isHtml));
            el.addEventListener('focusout', closeActiveTooltip);
        });

        // 2. Contextual Popover Triggers
        const popoverTriggers = targetDoc.querySelectorAll('[data-floating-popover]');
        popoverTriggers.forEach(el => {
            if (el.dataset.floatingBoundPopover) return;
            el.dataset.floatingBoundPopover = 'true';
            el.classList.add('floating-trigger');
            el.setAttribute('aria-haspopup', 'dialog');
            el.setAttribute('aria-expanded', 'false');
            if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');

            const triggerAction = (e) => {
                e.stopPropagation();
                const title = el.getAttribute('data-popover-title') || 'Forensic Insight';
                const content = el.getAttribute('data-floating-popover') || '';
                showPopover(el, title, content);
            };

            el.addEventListener('click', triggerAction);
            el.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    triggerAction(e);
                }
            });
        });

        // 3. URL Intelligence Detail Triggers
        const urlTriggers = targetDoc.querySelectorAll('[data-floating-url-meta]');
        urlTriggers.forEach(el => {
            if (el.dataset.floatingBoundUrl) return;
            el.dataset.floatingBoundUrl = 'true';
            el.classList.add('floating-trigger');
            el.setAttribute('aria-haspopup', 'dialog');
            el.setAttribute('aria-expanded', 'false');
            if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');

            const triggerAction = (e) => {
                e.stopPropagation();
                const meta = el.getAttribute('data-floating-url-meta');
                showUrlDetailPanel(el, meta);
            };

            el.addEventListener('click', triggerAction);
            el.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    triggerAction(e);
                }
            });
        });

        // 4. Evidence Inspection Triggers
        const evidenceTriggers = targetDoc.querySelectorAll('[data-floating-evidence-meta]');
        evidenceTriggers.forEach(el => {
            if (el.dataset.floatingBoundEvidence) return;
            el.dataset.floatingBoundEvidence = 'true';
            el.classList.add('floating-trigger');
            el.setAttribute('aria-haspopup', 'dialog');
            el.setAttribute('aria-expanded', 'false');
            if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');

            const triggerAction = (e) => {
                e.stopPropagation();
                const data = el.getAttribute('data-floating-evidence-meta');
                showEvidencePanel(el, data);
            };

            el.addEventListener('click', triggerAction);
            el.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    triggerAction(e);
                }
            });
        });
    }

    // Global event listeners for dismissal
    targetDoc.addEventListener('click', (e) => {
        if (!activeFloating) return;
        const { trigger, panel } = activeFloating;
        if (!panel.contains(e.target) && !trigger.contains(e.target)) {
            closeActiveFloating();
        }
    });

    targetDoc.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (activeFloating) {
                const trg = activeFloating.trigger;
                closeActiveFloating();
                if (trg && typeof trg.focus === 'function') trg.focus();
            }
            if (activeTooltip) {
                closeActiveTooltip();
            }
        }
    });

    // Debounced MutationObserver to detect Streamlit dynamic reruns without thrashing
    let debounceTimer = null;
    const observer = new MutationObserver(() => {
        if (debounceTimer) clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => {
            scanAndBindTriggers();
        }, 60);
    });

    observer.observe(targetDoc.body, {
        childList: true,
        subtree: true,
    });

    // Public coordinator object
    targetWin.__phishlensFloatingUI = {
        initialized: true,
        scanAndBindTriggers,
        showTooltip,
        showPopover,
        showUrlDetailPanel,
        showEvidencePanel,
        closeActiveFloating,
        closeActiveTooltip,
    };

    // Initial scan
    scanAndBindTriggers();
    console.log('[PhishLens] Floating UI initialized successfully with @floating-ui/dom v1.8.0.');
})();
