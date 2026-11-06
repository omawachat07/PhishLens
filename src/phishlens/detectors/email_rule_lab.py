"""Email-specific detection engineering and regression evaluation.

This module is intentionally limited to signals present in email artifacts. It is
not a SIEM, general IOC platform, URL crawler, or endpoint detection engine.
"""

from dataclasses import asdict, dataclass
from email.utils import parseaddr
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional
from urllib.parse import urlsplit


@dataclass(frozen=True)
class EmailRule:
    rule_id: str
    name: str
    description: str
    severity: str
    points: int
    version: str = "1.0.0"
    status: str = "ACTIVE"
    false_positive_notes: str = ""


@dataclass(frozen=True)
class EmailSignalContext:
    from_domain: str = ""
    reply_to_domain: str = ""
    dmarc_status: str = "UNKNOWN"
    anchor_mismatches: int = 0
    has_credential_language: bool = False
    has_embedded_link: bool = False
    double_extension_attachments: int = 0


@dataclass(frozen=True)
class EmailRuleMatch:
    rule_id: str
    rule_name: str
    severity: str
    points: int
    explanation: str


@dataclass(frozen=True)
class EmailRuleEvaluation:
    matches: List[EmailRuleMatch]
    risk_points: int
    decision: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "matches": [asdict(match) for match in self.matches],
            "risk_points": self.risk_points,
            "decision": self.decision,
            "decision_threshold": 35,
            "decision_note": (
                "This email-rule signal summary is advisory and does not replace "
                "the primary PhishLens assessment."
            ),
        }


@dataclass(frozen=True)
class EmailScenario:
    scenario_id: str
    name: str
    ground_truth: str
    context: EmailSignalContext
    explanation: str


@dataclass(frozen=True)
class EvaluationMetrics:
    tp: int
    tn: int
    fp: int
    fn: int
    precision: Optional[float]
    recall: Optional[float]
    f1_score: Optional[float]
    specificity: Optional[float]
    false_positive_rate: Optional[float]
    decision_coverage: float
    sample_count: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


DEFAULT_EMAIL_RULES: tuple[EmailRule, ...] = (
    EmailRule(
        "PL-EMAIL-001",
        "Sender and Reply-To domain mismatch",
        "The visible sender domain differs from the Reply-To domain.",
        "HIGH",
        25,
        false_positive_notes=(
            "Legitimate ticketing, mailing-list and delegated-send systems may use "
            "different Reply-To domains. Treat this as a signal, not proof."
        ),
    ),
    EmailRule(
        "PL-EMAIL-002",
        "Displayed link and destination mismatch",
        "A link's displayed destination host differs from its actual href host.",
        "HIGH",
        30,
        false_positive_notes=(
            "URL shorteners and branded redirect services can create benign "
            "differences; interpret in context."
        ),
    ),
    EmailRule(
        "PL-EMAIL-003",
        "DMARC authentication failure",
        "The independent DMARC evaluation reports a fail result.",
        "MEDIUM",
        15,
        false_positive_notes=(
            "Forwarding and mailing-list transformations can affect authentication. "
            "A DMARC failure alone must not classify a message as phishing."
        ),
    ),
    EmailRule(
        "PL-EMAIL-004",
        "Double-extension attachment name",
        "An attachment uses a document-like extension followed by an executable or script extension.",
        "HIGH",
        25,
        false_positive_notes=(
            "The rule evaluates the filename only. Confirm detected file type and "
            "other evidence before drawing conclusions."
        ),
    ),
    EmailRule(
        "PL-EMAIL-005",
        "Credential language combined with an embedded link",
        "Credential-verification language is present alongside at least one embedded URL.",
        "MEDIUM",
        15,
        false_positive_notes=(
            "Legitimate identity-provider notifications may contain similar wording. "
            "The rule requires analyst review and corroboration."
        ),
    ),
)


class EmailDetectionEngine:
    """Evaluate a small, explainable catalog of email-only detection rules."""

    DECISION_THRESHOLD = 35

    def __init__(self, rules: Iterable[EmailRule] = DEFAULT_EMAIL_RULES):
        self.rules = tuple(rules)

    def evaluate(self, context: EmailSignalContext) -> EmailRuleEvaluation:
        matches: List[EmailRuleMatch] = []
        for rule in self.rules:
            explanation = self._match_rule(rule.rule_id, context)
            if explanation:
                matches.append(
                    EmailRuleMatch(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        points=rule.points,
                        explanation=explanation,
                    )
                )
        points = sum(match.points for match in matches)
        return EmailRuleEvaluation(
            matches=matches,
            risk_points=points,
            decision=(
                "PHISHING_INDICATORS_PRESENT"
                if points >= self.DECISION_THRESHOLD
                else "NO_STRONG_RULE_MATCH"
            ),
        )

    @staticmethod
    def _match_rule(rule_id: str, context: EmailSignalContext) -> str:
        if rule_id == "PL-EMAIL-001":
            if (
                context.from_domain
                and context.reply_to_domain
                and context.from_domain.lower() != context.reply_to_domain.lower()
            ):
                return (
                    f"From domain '{context.from_domain}' differs from Reply-To "
                    f"domain '{context.reply_to_domain}'."
                )
        elif rule_id == "PL-EMAIL-002" and context.anchor_mismatches > 0:
            return (
                f"{context.anchor_mismatches} displayed link(s) do not match "
                "their actual destination host."
            )
        elif rule_id == "PL-EMAIL-003" and context.dmarc_status.lower() == "fail":
            return "The available DMARC evaluation explicitly reports fail."
        elif rule_id == "PL-EMAIL-004" and context.double_extension_attachments > 0:
            return (
                f"{context.double_extension_attachments} attachment filename(s) "
                "use a document-like extension followed by an executable/script extension."
            )
        elif (
            rule_id == "PL-EMAIL-005"
            and context.has_credential_language
            and context.has_embedded_link
        ):
            return "Credential-verification language appears together with an embedded URL."
        return ""

    def evaluate_email(
        self,
        parsed_email: Any,
        url_report: Optional[Any] = None,
        auth_report: Optional[Any] = None,
        attachment_report: Optional[Any] = None,
    ) -> EmailRuleEvaluation:
        """Build email-specific signals from existing PhishLens analysis objects."""
        from_header = getattr(getattr(parsed_email, "metadata", None), "from_header", "") or ""
        reply_to = ""
        headers = getattr(parsed_email, "headers", None)
        if headers is not None and hasattr(headers, "get"):
            reply_to = headers.get("Reply-To", "") or ""

        _, from_address = parseaddr(from_header)
        _, reply_address = parseaddr(reply_to)
        from_domain = from_address.rsplit("@", 1)[-1].lower() if "@" in from_address else ""
        reply_domain = reply_address.rsplit("@", 1)[-1].lower() if "@" in reply_address else ""

        urls = getattr(url_report, "extracted_urls", []) or []
        anchor_mismatches = 0
        for extracted in urls:
            anchor = (getattr(extracted, "anchor_text", None) or "").strip()
            destination = (getattr(extracted, "normalized_url", None) or
                           getattr(extracted, "raw_url", "") or "")
            anchor_host = self._host_from_text(anchor)
            destination_host = self._host_from_text(destination)
            if anchor_host and destination_host and anchor_host != destination_host:
                anchor_mismatches += 1

        dmarc = getattr(auth_report, "dmarc", None)
        dmarc_status = getattr(dmarc, "status", "UNKNOWN") if dmarc else "UNKNOWN"

        body_text = []
        for part in getattr(parsed_email, "parts", []) or []:
            content_type = (getattr(part, "content_type", "") or "").lower()
            if content_type.startswith("text/") and not getattr(part, "is_attachment", False):
                payload = getattr(part, "raw_payload_bytes", b"") or b""
                body_text.append(payload[:100_000].decode("utf-8", errors="replace"))
        body = " ".join(body_text).lower()
        credential_language = bool(
            re.search(
                r"\\b(verify your password|confirm your account|update your credentials|"
                r"password expires|validate your account|sign in to verify)\\b",
                body,
            )
        )

        double_extensions = 0
        dangerous_suffixes = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "hta"}
        safe_suffixes = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt"}
        for attachment in getattr(attachment_report, "inspected_attachments", []) or []:
            filename = (getattr(attachment, "sanitized_filename", "") or "").lower()
            suffixes = filename.rsplit(".", 2)
            if len(suffixes) == 3 and suffixes[-2] in safe_suffixes and suffixes[-1] in dangerous_suffixes:
                double_extensions += 1

        context = EmailSignalContext(
            from_domain=from_domain,
            reply_to_domain=reply_domain,
            dmarc_status=str(dmarc_status),
            anchor_mismatches=anchor_mismatches,
            has_credential_language=credential_language,
            has_embedded_link=bool(urls),
            double_extension_attachments=double_extensions,
        )
        return self.evaluate(context)

    @staticmethod
    def _host_from_text(value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        candidate = value if "://" in value else f"https://{value}"
        try:
            return (urlsplit(candidate).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""


def load_builtin_scenarios() -> List[EmailScenario]:
    """Return deterministic, synthetic scenarios using example-only domains."""
    return [
        EmailScenario(
            "PL-SYN-001", "Credential lure with deceptive link", "PHISHING",
            EmailSignalContext(
                from_domain="accounts.example", dmarc_status="pass",
                anchor_mismatches=1, has_credential_language=True, has_embedded_link=True,
            ),
            "A credential verification request links to a host different from its displayed destination.",
        ),
        EmailScenario(
            "PL-SYN-002", "Payment request with Reply-To divergence", "PHISHING",
            EmailSignalContext(
                from_domain="vendor.example", reply_to_domain="mailbox.example",
                dmarc_status="fail",
            ),
            "A payment-themed message uses a different reply domain and fails DMARC.",
        ),
        EmailScenario(
            "PL-SYN-003", "Spoofed sender with authentication failure", "PHISHING",
            EmailSignalContext(from_domain="brand.example", dmarc_status="fail",
                               double_extension_attachments=1),
            "An impersonation-style message combines DMARC failure with a deceptive attachment filename.",
        ),
        EmailScenario(
            "PL-SYN-004", "Credential lure with suspicious attachment name", "PHISHING",
            EmailSignalContext(from_domain="service.example", has_credential_language=True,
                               has_embedded_link=True, double_extension_attachments=1),
            "Credential language, an embedded URL and a double-extension attachment are present.",
        ),
        EmailScenario(
            "PL-SYN-005", "Low-signal suspicious message", "PHISHING",
            EmailSignalContext(from_domain="notice.example", has_credential_language=True),
            "A labelled phishing sample contains only a weak credential-language signal; rules should miss it.",
        ),
        EmailScenario(
            "PL-SYN-006", "Routine internal business message", "BENIGN",
            EmailSignalContext(from_domain="corp.example", reply_to_domain="corp.example",
                               dmarc_status="pass"),
            "A normal internal message with aligned sender identity and passing DMARC.",
        ),
        EmailScenario(
            "PL-SYN-007", "Legitimate mailing-list message", "BENIGN",
            EmailSignalContext(from_domain="list.example", reply_to_domain="list.example",
                               dmarc_status="pass", has_embedded_link=True),
            "A mailing-list message contains a link but no mismatch or credential lure.",
        ),
        EmailScenario(
            "PL-SYN-008", "Forwarded message with unavailable DMARC", "BENIGN",
            EmailSignalContext(from_domain="partner.example", dmarc_status="none"),
            "Forwarding context has no DMARC result; absence is not treated as failure.",
        ),
        EmailScenario(
            "PL-SYN-009", "Legitimate invoice notification", "BENIGN",
            EmailSignalContext(from_domain="billing.example", reply_to_domain="billing.example",
                               dmarc_status="pass"),
            "A routine invoice notification with an ordinary document attachment.",
        ),
        EmailScenario(
            "PL-SYN-010", "Legitimate identity-provider reminder", "BENIGN",
            EmailSignalContext(from_domain="identity.example", reply_to_domain="identity.example",
                               dmarc_status="pass", has_credential_language=True,
                               has_embedded_link=True),
            "A benign identity-provider reminder demonstrates why credential language alone is insufficient.",
        ),
    ]


def evaluate_scenarios(
    scenarios: Iterable[EmailScenario],
    engine: Optional[EmailDetectionEngine] = None,
) -> tuple[EvaluationMetrics, List[Dict[str, Any]]]:
    """Replay a labelled dataset and calculate confusion-matrix metrics."""
    active_engine = engine or EmailDetectionEngine()
    rows: List[Dict[str, Any]] = []
    tp = tn = fp = fn = 0
    for scenario in scenarios:
        result = active_engine.evaluate(scenario.context)
        predicted = "PHISHING" if result.risk_points >= active_engine.DECISION_THRESHOLD else "BENIGN"
        actual = scenario.ground_truth.upper()
        if actual == "PHISHING" and predicted == "PHISHING":
            tp += 1
        elif actual == "BENIGN" and predicted == "BENIGN":
            tn += 1
        elif actual == "BENIGN" and predicted == "PHISHING":
            fp += 1
        else:
            fn += 1
        rows.append({
            "scenario_id": scenario.scenario_id,
            "scenario": scenario.name,
            "ground_truth": actual,
            "predicted": predicted,
            "risk_points": result.risk_points,
            "matched_rules": ", ".join(match.rule_id for match in result.matches) or "None",
            "correct": actual == predicted,
            "explanation": scenario.explanation,
        })

    total = len(rows)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    specificity = tn / (tn + fp) if tn + fp else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    fpr = fp / (fp + tn) if fp + tn else None
    metrics = EvaluationMetrics(
        tp=tp, tn=tn, fp=fp, fn=fn, precision=precision, recall=recall,
        f1_score=f1, specificity=specificity, false_positive_rate=fpr,
        decision_coverage=1.0 if total else 0.0, sample_count=total,
    )
    return metrics, rows
