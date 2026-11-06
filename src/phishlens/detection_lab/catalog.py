"""
Email Detection Engineering Lab Rule Catalog (Milestone M3).

Provides the complete versioned catalog of 20 production email detection rules
spanning all 10 specialized email attack families.
"""

from typing import List

from phishlens.detection_lab.models import (
    AttackFamily,
    DetectionRule,
    RuleLifecycleStatus,
    RuleSeverity,
)


def get_default_rule_catalog() -> List[DetectionRule]:
    """Return the complete baseline catalog of versioned email detection rules."""
    return [
        # Family 1: Display-Name Impersonation
        DetectionRule(
            rule_id="PL-R-101",
            name="Display-Name Embedded Email Mismatch",
            version="1.2.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.DISPLAY_NAME_SPOOFING,
            description=(
                "Detects when a display name contains an embedded email address "
                "that diverges from the actual RFC 5322 From address."
            ),
            attack_behavior="Adversary embeds a trusted address in the visible name to deceive MUA users.",
            required_signals=["From header display_name", "From header address"],
            detection_logic_summary=(
                "Extracts email pattern inside display_name. Flags if embedded email does not match addr-spec."
            ),
            severity=RuleSeverity.HIGH,
            confidence_weight=0.90,
            score_impact=25.0,
            evidence_schema=["display_name", "embedded_email", "actual_address"],
            false_positive_considerations="Shared inboxes with descriptive names; forwarders appending original sender.",
            known_limitations="Does not flag impersonation using pure display name strings without email tokens.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["identity_display_spoof.eml", "phish_09_display_spoof_bec.eml"],
            changelog=[
                {
                    "version": "1.2.0",
                    "date": "2026-11-01",
                    "change": "Strict case-insensitive addr-spec comparison.",
                },
                {"version": "1.0.0", "date": "2026-10-15", "change": "Initial rule baseline."},
            ],
        ),
        DetectionRule(
            rule_id="PL-R-102",
            name="Executive / Authority Brand Keyword Masquerade",
            version="1.1.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.DISPLAY_NAME_SPOOFING,
            description="Flags display names referencing VIP or security authority keywords from freemail senders.",
            attack_behavior="Masquerading as IT Support, CEO, or Security Team from Gmail/Yahoo/Hotmail.",
            required_signals=["From display_name", "From domain", "Public freemail list"],
            detection_logic_summary=(
                "Matches authority keywords (IT Support, Helpdesk, CEO, CFO) transmitted via consumer freemail domains."
            ),
            severity=RuleSeverity.MEDIUM,
            confidence_weight=0.75,
            score_impact=15.0,
            evidence_schema=["display_name", "from_domain", "matched_keyword"],
            false_positive_considerations="Legitimate executives sending from personal freemail during off-hours.",
            known_limitations="Requires maintained dictionary of authority keywords and freemail domains.",
            mitre_attack_id="T1566.001",
            mitre_attack_name="Phishing: Spearphishing Attachment",
            test_fixtures=["phish_09_display_spoof_bec.eml"],
            changelog=[
                {
                    "version": "1.1.0",
                    "date": "2026-11-03",
                    "change": "Added SaaS IT Helpdesk keywords.",
                },
                {"version": "1.0.0", "date": "2026-10-20", "change": "Initial rule creation."},
            ],
        ),
        # Family 2: Reply-To / From Mismatch
        DetectionRule(
            rule_id="PL-R-201",
            name="Reply-To Domain Diversion",
            version="1.3.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.REPLY_TO_DIVERSION,
            description="Flags emails where Reply-To domain differs from From domain, diverting responses to external infrastructure.",
            attack_behavior="Adversary spoofs From address but routes victim replies to an adversary-controlled mailbox.",
            required_signals=["From domain", "Reply-To domain", "Mailing list headers"],
            detection_logic_summary=(
                "Calculates registered domain mismatch between From and Reply-To while suppressing RFC 2369 mailing lists."
            ),
            severity=RuleSeverity.MEDIUM,
            confidence_weight=0.80,
            score_impact=15.0,
            evidence_schema=["from_domain", "reply_to_domain", "is_mailing_list"],
            false_positive_considerations="CRM and ticketing systems (ZenDesk, Jira) that route replies into ticket queues.",
            known_limitations="Legitimate commercial marketing platforms regularly divert replies to tracking domains.",
            mitre_attack_id="T1566.001",
            mitre_attack_name="Phishing: Spearphishing Attachment",
            test_fixtures=["identity_mismatches.eml", "phish_09_display_spoof_bec.eml"],
            changelog=[
                {
                    "version": "1.3.0",
                    "date": "2026-11-05",
                    "change": "Added automatic suppression for RFC 2369 mailing lists.",
                },
                {"version": "1.0.0", "date": "2026-10-18", "change": "Initial rule release."},
            ],
        ),
        DetectionRule(
            rule_id="PL-R-202",
            name="Corporate From with Freemail Reply-To",
            version="1.0.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.REPLY_TO_DIVERSION,
            description="Detects visible corporate From header paired with a consumer freemail Reply-To address.",
            attack_behavior="Executive impersonation diverting confidential replies to adversary Gmail or Yahoo account.",
            required_signals=["From domain", "Reply-To address", "Freemail database"],
            detection_logic_summary=(
                "Flags corporate domain in From combined with known consumer freemail provider in Reply-To."
            ),
            severity=RuleSeverity.HIGH,
            confidence_weight=0.85,
            score_impact=20.0,
            evidence_schema=["from_domain", "reply_to_address", "freemail_provider"],
            false_positive_considerations="Rare small-business owners using personal accounts for business communication.",
            known_limitations="Does not trigger if adversary uses a purchased custom domain instead of freemail.",
            mitre_attack_id="T1566.001",
            mitre_attack_name="Phishing: Spearphishing Attachment",
            test_fixtures=["phish_09_display_spoof_bec.eml"],
            changelog=[
                {"version": "1.0.0", "date": "2026-10-25", "change": "Initial production release."}
            ],
        ),
        # Family 3: Return-Path Misalignment
        DetectionRule(
            rule_id="PL-R-301",
            name="Return-Path Envelope Misalignment",
            version="1.2.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.RETURN_PATH_MISALIGNMENT,
            description="Identifies misalignment between RFC 5321 Return-Path (envelope sender) and RFC 5322 From header.",
            attack_behavior="Adversary controls bounce processing on separate infrastructure while spoofing From.",
            required_signals=["Return-Path domain", "From domain"],
            detection_logic_summary="Compares organizational domain of Return-Path against visible From header.",
            severity=RuleSeverity.LOW,
            confidence_weight=0.60,
            score_impact=5.0,
            evidence_schema=["return_path_domain", "from_domain"],
            false_positive_considerations="Third-party email service providers (SendGrid, Mailgun) routing bounces through ESP domains.",
            known_limitations="Requires SPF alignment under DMARC to be conclusive on its own.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["identity_mismatches.eml"],
            changelog=[
                {
                    "version": "1.2.0",
                    "date": "2026-11-02",
                    "change": "Public Suffix List organizational domain normalization.",
                }
            ],
        ),
        # Family 4: Authentication Failures
        DetectionRule(
            rule_id="PL-R-401",
            name="DMARC Policy Enforcement Rejection",
            version="2.0.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.AUTHENTICATION_FAILURE,
            description="Detects message failing both SPF and DKIM alignment against published DMARC policy with reject/quarantine.",
            attack_behavior="Direct unauthorized domain spoofing where the author domain enforces protective DMARC.",
            required_signals=[
                "DMARC status",
                "SPF alignment",
                "DKIM alignment",
                "Published policy",
            ],
            detection_logic_summary="Flags DMARC status == 'fail' with published disposition in ('reject', 'quarantine').",
            severity=RuleSeverity.HIGH,
            confidence_weight=0.95,
            score_impact=30.0,
            evidence_schema=["from_domain", "published_policy", "spf_aligned", "dkim_aligned"],
            false_positive_considerations="Broken mailing lists that modify message headers and bodies without ARC re-signing.",
            known_limitations="Only operates on domains that have published an explicit DMARC record.",
            mitre_attack_id="T1586.002",
            mitre_attack_name="Compromise Accounts: Email Accounts",
            test_fixtures=["auth_results_scenarios.eml"],
            changelog=[
                {
                    "version": "2.0.0",
                    "date": "2026-11-01",
                    "change": "RFC 9989 alignment verification upgrade.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-402",
            name="SPF Hard Fail (-all)",
            version="1.4.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.AUTHENTICATION_FAILURE,
            description="Detects sending MTA connecting from an IP explicitly prohibited by domain's published SPF record.",
            attack_behavior="Adversary sending from unlisted infrastructure against a domain with strict -all policy.",
            required_signals=["Connecting IP", "SPF record", "SPF evaluation result"],
            detection_logic_summary="Flags SPF result == 'fail' with -all qualifier evaluated.",
            severity=RuleSeverity.HIGH,
            confidence_weight=0.90,
            score_impact=20.0,
            evidence_schema=["client_ip", "spf_record", "envelope_sender"],
            false_positive_considerations="Auto-forwarding relays that forward email without rewriting envelope sender (SRS).",
            known_limitations="Requires connecting IP to be verified from trusted boundary gateway.",
            mitre_attack_id="T1586.002",
            mitre_attack_name="Compromise Accounts: Email Accounts",
            test_fixtures=["auth_results_scenarios.eml"],
            changelog=[
                {
                    "version": "1.4.0",
                    "date": "2026-10-28",
                    "change": "RFC 7208 10-lookup limit circuit breaker validation.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-403",
            name="DKIM Cryptographic Verification Failure",
            version="1.1.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.AUTHENTICATION_FAILURE,
            description="Detects DKIM signature where cryptographic hash or RSA/Ed25519 signature computation fails.",
            attack_behavior="Message body or signed headers were tampered with in transit, or signature was forged.",
            required_signals=["DKIM-Signature", "DNS public key", "Body hash verification"],
            detection_logic_summary="Flags DKIMResult status == 'fail' indicating body hash mismatch or invalid RSA signature.",
            severity=RuleSeverity.MEDIUM,
            confidence_weight=0.85,
            score_impact=15.0,
            evidence_schema=["signing_domain", "selector", "body_hash_valid", "signature_valid"],
            false_positive_considerations="MTA antivirus footers or mail filter disclaimers appended during transit.",
            known_limitations="Does not indicate malicious intent if an intermediate benign gateway modified content.",
            mitre_attack_id="T1586.002",
            mitre_attack_name="Compromise Accounts: Email Accounts",
            test_fixtures=["auth_results_scenarios.eml"],
            changelog=[
                {
                    "version": "1.1.0",
                    "date": "2026-10-22",
                    "change": "Distinguishes body hash mismatch from signature math error.",
                }
            ],
        ),
        # Family 5: Lookalike Domains
        DetectionRule(
            rule_id="PL-R-501",
            name="Brand Combosquatting Domain Impersonation",
            version="2.1.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.LOOKALIKE_DOMAIN,
            description="Identifies domain names that combine a protected brand name with deceptive security or account keywords.",
            attack_behavior="Adversary registers microsoft-verify.com or paypal-security-update.com to harvest credentials.",
            required_signals=[
                "Extracted domain",
                "Protected brands catalog",
                "Combosquatting wordlist",
            ],
            detection_logic_summary="Flags domain containing protected brand + hyphen/keyword (e.g., login, auth, support).",
            severity=RuleSeverity.CRITICAL,
            confidence_weight=0.95,
            score_impact=30.0,
            evidence_schema=["target_domain", "matched_brand", "combosquatting_keyword"],
            false_positive_considerations="Legitimate brand partnership microsites (e.g., chase-partner.com).",
            known_limitations="Limited to brands included in the protected brand intelligence dictionary.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["phish_01_credential.eml", "phish_02_brand_m365.eml"],
            changelog=[
                {
                    "version": "2.1.0",
                    "date": "2026-11-06",
                    "change": "Hyphenated brand boundary validation calibration.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-502",
            name="Levenshtein Typosquatting of Protected Brand",
            version="1.5.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.LOOKALIKE_DOMAIN,
            description="Detects candidate domain labels with small edit distance (1-2 edits) to high-profile target brands.",
            attack_behavior="Adversary registers app1e.com or micros0ft.com with subtle character substitutions.",
            required_signals=["Candidate label", "Protected brand catalog", "Levenshtein distance"],
            detection_logic_summary="Flags distance == 1 on labels length >= 4, or distance == 2 on labels length >= 8.",
            severity=RuleSeverity.HIGH,
            confidence_weight=0.90,
            score_impact=25.0,
            evidence_schema=["candidate_label", "matched_brand", "edit_distance"],
            false_positive_considerations="Short acronyms that coincidentally differ by one letter from a brand.",
            known_limitations="Requires curated target brand list; computationally bounded to prevent ReDoS.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["phish_03_typosquatting_apple.eml"],
            changelog=[
                {
                    "version": "1.5.0",
                    "date": "2026-10-30",
                    "change": "Added label length threshold guardrails.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-503",
            name="IDN Homoglyph / Mixed-Script Confusable",
            version="1.3.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.LOOKALIKE_DOMAIN,
            description="Flags domain labels mixing Cyrillic, Greek, or Unicode confusables visually identical to Latin characters.",
            attack_behavior="Visual deception where Cyrillic 'а' replaces Latin 'a' in a domain name (xn--...).",
            required_signals=[
                "Domain unicode representation",
                "Script detection",
                "Confusable mapping",
            ],
            detection_logic_summary="Decodes Punycode. Flags mixed-script presence or confusable substitution matching target brand.",
            severity=RuleSeverity.CRITICAL,
            confidence_weight=0.95,
            score_impact=35.0,
            evidence_schema=["raw_hostname", "unicode_domain", "scripts_detected", "confusables"],
            false_positive_considerations="Legitimate multilingual international domain names (IDN) in native scripts.",
            known_limitations="Pure single-script non-Latin domains without Latin mixing are evaluated separately.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["phish_10_homoglyph_url.eml"],
            changelog=[
                {
                    "version": "1.3.0",
                    "date": "2026-11-04",
                    "change": "Unicode 15.0 confusable table update.",
                }
            ],
        ),
        # Family 6: Deceptive Anchors
        DetectionRule(
            rule_id="PL-R-601",
            name="HTML Anchor Text vs Destination Mismatch",
            version="2.0.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.DECEPTIVE_ANCHOR,
            description="Detects anchor display text showing one domain while href attribute routes to an entirely different host.",
            attack_behavior="Anchor text shows 'https://chase.com' but actual hyperlink leads to credential harvesting site.",
            required_signals=["Anchor display text", "Href destination URL", "URL parser"],
            detection_logic_summary="Parses display text for URL structure. Flags mismatch between display domain and href domain.",
            severity=RuleSeverity.CRITICAL,
            confidence_weight=0.95,
            score_impact=35.0,
            evidence_schema=["display_text", "display_domain", "href_domain", "raw_href"],
            false_positive_considerations="Enterprise click-time protection wrappers (Proofpoint, Microsoft Defender SafeLinks).",
            known_limitations="Requires static HTML anchor parsing; does not apply to non-URL anchor labels ('Click Here').",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["phish_04_anchor_mismatch.eml"],
            changelog=[
                {
                    "version": "2.0.0",
                    "date": "2026-11-05",
                    "change": "Whitelisted legitimate enterprise link wrappers.",
                }
            ],
        ),
        # Family 7: Credential Lures
        DetectionRule(
            rule_id="PL-R-701",
            name="Direct IP-Literal Web Link with Non-Standard Port",
            version="1.2.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.CREDENTIAL_LURE,
            description="Flags extracted URLs targeting public IP literal destinations, particularly on non-standard HTTP ports.",
            attack_behavior="Adversary bypassing DNS reputation and domain takedown by pointing directly to raw server IP.",
            required_signals=["Extracted URL", "URL host parser", "IP address classifier"],
            detection_logic_summary="Flags host matching IPv4/IPv6 literal with public classification, escalated if port != 80/443.",
            severity=RuleSeverity.HIGH,
            confidence_weight=0.85,
            score_impact=20.0,
            evidence_schema=["url", "ip_address", "port", "ip_classification"],
            false_positive_considerations="Internal development or router admin links inside benign internal test emails.",
            known_limitations="Does not resolve hostnames to IP addresses (offline passive inspection only).",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["phish_05_ip_literal_port.eml"],
            changelog=[
                {
                    "version": "1.2.0",
                    "date": "2026-11-02",
                    "change": "Strict public IP eligibility classification.",
                }
            ],
        ),
        # Family 8: Attachment Deception
        DetectionRule(
            rule_id="PL-R-801",
            name="Executable Double-Extension Masquerade",
            version="2.0.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.ATTACHMENT_DECEPTION,
            description="Detects attachments using double extensions (e.g. .pdf.exe, .docx.scr) to disguise executable payloads.",
            attack_behavior="Exploiting Windows default behavior of hiding known file extensions to trick user into executing malware.",
            required_signals=[
                "Attachment filename",
                "Magic byte sniffing",
                "File extension parser",
            ],
            detection_logic_summary="Flags filename matching deceptive doc extension followed by executable extension (.exe, .vbs, .bat).",
            severity=RuleSeverity.CRITICAL,
            confidence_weight=0.98,
            score_impact=40.0,
            evidence_schema=["filename", "disguised_extension", "actual_extension", "magic_bytes"],
            false_positive_considerations="Extremely rare in legitimate enterprise correspondence.",
            known_limitations="Requires static filename parsing; does not inspect binary instructions.",
            mitre_attack_id="T1204.002",
            mitre_attack_name="User Execution: Malicious File",
            test_fixtures=["phish_06_double_extension.eml"],
            changelog=[
                {
                    "version": "2.0.0",
                    "date": "2026-10-31",
                    "change": "Added PE/ELF/Mach-O magic byte cross-validation.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-802",
            name="Active VBA Macro in Office Container (.docm/.xlsm)",
            version="1.4.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.ATTACHMENT_DECEPTION,
            description="Identifies Microsoft Office macro-enabled containers embedding vbaProject.bin structures.",
            attack_behavior="Malware delivery using malicious VBA macros triggered on document opening or content enablement.",
            required_signals=[
                "Attachment MIME type",
                "OOXML ZIP inspection",
                "Embedded vbaProject flag",
            ],
            detection_logic_summary="Inspects OOXML package entries in-memory without executing; flags presence of vbaProject.bin.",
            severity=RuleSeverity.HIGH,
            confidence_weight=0.90,
            score_impact=25.0,
            evidence_schema=["filename", "mime_type", "macro_detected", "vba_binary_present"],
            false_positive_considerations="Legitimate enterprise accounting spreadsheets with approved workflow macros.",
            known_limitations="Does not decompile or analyze VBA source code (delegated to BinaryScope).",
            mitre_attack_id="T1059.005",
            mitre_attack_name="Command and Scripting Interpreter: Visual Basic",
            test_fixtures=["phish_07_macro_docm.eml"],
            changelog=[
                {
                    "version": "1.4.0",
                    "date": "2026-11-01",
                    "change": "In-memory safe OOXML traversal without disk extraction.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-803",
            name="Archive Directory Traversal Exploit Path",
            version="1.2.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.ATTACHMENT_DECEPTION,
            description="Detects archive entries with relative path traversal tokens (../ or ..\\) designed to break out of extraction directory.",
            attack_behavior="Zip-Slip vulnerability exploit attempting to overwrite arbitrary host system files on extraction.",
            required_signals=["Archive entry filenames", "ZIP header parser"],
            detection_logic_summary="Inspects entry header paths; flags any relative traversal or absolute root path declarations.",
            severity=RuleSeverity.CRITICAL,
            confidence_weight=0.98,
            score_impact=40.0,
            evidence_schema=["archive_filename", "malicious_entry_path"],
            false_positive_considerations="Severely malformed legacy backup archives.",
            known_limitations="Static zip header scan only; does not decompress archive payload.",
            mitre_attack_id="T1204.002",
            mitre_attack_name="User Execution: Malicious File",
            test_fixtures=["phish_08_archive_traversal.eml"],
            changelog=[
                {
                    "version": "1.2.0",
                    "date": "2026-10-29",
                    "change": "Enforces bounded traversal check on first 100 entries.",
                }
            ],
        ),
        # Family 9: Transit Routing Anomalies
        DetectionRule(
            rule_id="PL-R-901",
            name="Negative Transit Latency Clock Skew Anomaly",
            version="1.1.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.TRANSIT_ROUTING_ANOMALY,
            description="Identifies chronological reversal in Received headers where subsequent hop timestamp predates prior hop.",
            attack_behavior="Fabricated Received headers injected by adversary to conceal true originating relay.",
            required_signals=["Received headers", "Date header parser", "Hop chronological chain"],
            detection_logic_summary="Calculates delta_t across adjacent hops; flags delta_t < -60 seconds.",
            severity=RuleSeverity.LOW,
            confidence_weight=0.70,
            score_impact=5.0,
            evidence_schema=["hop_index", "earlier_timestamp", "later_timestamp", "delta_seconds"],
            false_positive_considerations="Unsynchronized MTA clocks across independent enterprise gateways without NTP.",
            known_limitations="Does not prove malicious fabrication if clock skew is minor.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["route_timestamp_anomaly.eml"],
            changelog=[
                {
                    "version": "1.1.0",
                    "date": "2026-10-24",
                    "change": "Increased threshold from -10s to -60s to reduce clock drift FPs.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-902",
            name="Direct Public IP Ingestion Without Intermediate Relay",
            version="1.0.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.TRANSIT_ROUTING_ANOMALY,
            description="Flags inbound email where the boundary gateway connects directly from a dynamic or residential IP range.",
            attack_behavior="Spam botnet node directly delivering email bypassing proper egress relay infrastructure.",
            required_signals=["Receiving hop IP", "IP classification"],
            detection_logic_summary="Evaluates earliest public hop IP against private/reserved and single-hop boundaries.",
            severity=RuleSeverity.LOW,
            confidence_weight=0.65,
            score_impact=5.0,
            evidence_schema=["connecting_ip", "hop_count"],
            false_positive_considerations="Direct peer-to-peer SMTP delivery in decentralized networks.",
            known_limitations="Requires trusted receiving gateway hop at index 0.",
            mitre_attack_id="T1566.002",
            mitre_attack_name="Phishing: Spearphishing Link",
            test_fixtures=["route_multi_hop.eml"],
            changelog=[
                {"version": "1.0.0", "date": "2026-10-26", "change": "Initial baseline rule."}
            ],
        ),
        # Family 10: Business Email Compromise (BEC)
        DetectionRule(
            rule_id="PL-R-1001",
            name="BEC Urgent Financial Diversion / Wire Transfer Lure",
            version="1.3.0",
            status=RuleLifecycleStatus.ACTIVE,
            attack_family=AttackFamily.BUSINESS_EMAIL_COMPROMISE,
            description="Identifies executive display name spoofing combined with urgent wire transfer or bank account modification language.",
            attack_behavior="CEO fraud tricking finance personnel into executing fraudulent wire transfers.",
            required_signals=[
                "Display name",
                "From domain",
                "Urgency tokens",
                "Financial transfer tokens",
            ],
            detection_logic_summary=(
                "Matches combination of spoofed sender cues + urgent action keywords + payment/invoice terms."
            ),
            severity=RuleSeverity.CRITICAL,
            confidence_weight=0.92,
            score_impact=35.0,
            evidence_schema=[
                "sender_name",
                "urgency_tokens",
                "financial_terms",
                "reply_to_mismatch",
            ],
            false_positive_considerations="Legitimate urgent finance department notifications during quarter-end.",
            known_limitations="Keyword matching can trigger on genuine accounting escalations without multi-signal corroboration.",
            mitre_attack_id="T1566.001",
            mitre_attack_name="Phishing: Spearphishing Attachment",
            test_fixtures=["phish_09_display_spoof_bec.eml"],
            changelog=[
                {
                    "version": "1.3.0",
                    "date": "2026-11-04",
                    "change": "Requires multi-signal corroboration before triggering.",
                }
            ],
        ),
        DetectionRule(
            rule_id="PL-R-1002",
            name="Payroll Direct Deposit Account Modification Lure",
            version="0.9.0",
            status=RuleLifecycleStatus.TESTING,
            attack_family=AttackFamily.BUSINESS_EMAIL_COMPROMISE,
            description="Detects employee masquerade requesting urgent HR or payroll direct deposit routing number changes.",
            attack_behavior="Adversary requests payroll diversion to an offshore or prepaid card account.",
            required_signals=["Subject keywords", "Body text tokens", "Sender identity"],
            detection_logic_summary="Flags direct deposit / payroll keywords from unauthenticated external or freemail sender.",
            severity=RuleSeverity.HIGH,
            confidence_weight=0.75,
            score_impact=20.0,
            evidence_schema=["matched_payroll_tokens", "sender_address"],
            false_positive_considerations="Legitimate employees emailing HR about bank account updates from personal accounts.",
            known_limitations="Currently in TESTING status; undergoing false-positive calibration on benign HR dataset.",
            mitre_attack_id="T1566.001",
            mitre_attack_name="Phishing: Spearphishing Attachment",
            test_fixtures=["phish_09_display_spoof_bec.eml"],
            changelog=[
                {
                    "version": "0.9.0",
                    "date": "2026-11-06",
                    "change": "Initial rule draft placed in TESTING status.",
                }
            ],
        ),
    ]
