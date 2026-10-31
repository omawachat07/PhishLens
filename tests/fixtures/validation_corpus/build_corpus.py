import base64
import io
import json
import os
import zipfile

corpus_dir = os.path.join(os.path.dirname(__file__), "")
os.makedirs(corpus_dir, exist_ok=True)

manifest = []


def write_eml(filename, content):
    full_path = os.path.join(corpus_dir, filename)
    with open(full_path, "wb") as f:
        f.write(content if isinstance(content, bytes) else content.encode("utf-8"))


# PHISH-01: Credential Phishing (PayPal)
p1 = """Received: from mail.attacker-infra.com (mail.attacker-infra.com [198.51.100.42])
    by gateway.victim-corp.com (Postfix) with ESMTP id 4X9Z8B12
    for <employee@victim-corp.com>; Sat, 31 Oct 2026 12:00:00 +0000
From: "Security Team" <support@paypal-security-update.com>
To: <employee@victim-corp.com>
Subject: URGENT: Your PayPal account has been restricted
Date: Sat, 31 Oct 2026 12:00:00 +0000
Message-ID: <attack.12345@attacker-infra.com>
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Dear customer, your account was restricted.</p>
<p><a href="http://login.paypal.com.verify-identity.ru/auth/login?session=active">Click Here to Unlock Account</a></p>
</body></html>"""
write_eml("phish_01_credential.eml", p1)
manifest.append(
    {
        "sample_id": "PHISH-01",
        "file": "phish_01_credential.eml",
        "category": "Credential Phishing",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized real-world PayPal credential harvest lure vector",
        "description": "Combosquatting sender domain paired with deceptive subdomain link",
        "sanitization": "All customer and real infrastructure domains sanitized to RFC 2606 / RFC 5737 ranges",
        "limitations": "Offline evaluation cannot check external VT/reputation feeds without live consent",
    }
)

# PHISH-02: Brand Impersonation / Combosquatting (Microsoft 365)
p2 = """Received: from relay.cloud-delivery.org (relay.cloud-delivery.org [203.0.113.15])
    by gateway.victim-corp.com (Postfix) with ESMTP id 5Y8A9C23
    for <admin@victim-corp.com>; Sat, 31 Oct 2026 12:05:00 +0000
From: "Microsoft Online Services" <no-reply@microsoft-security-auth.net>
To: <admin@victim-corp.com>
Subject: Action Required: Microsoft 365 Password Expiration Alert
Date: Sat, 31 Oct 2026 12:05:00 +0000
Message-ID: <mso.98765@cloud-delivery.org>
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Your Microsoft 365 corporate credentials expire in 2 hours.</p>
<p><a href="https://microsoft-security-auth.net/portal/signin?ctx=prompt">Keep Same Password</a></p>
</body></html>"""
write_eml("phish_02_brand_m365.eml", p2)
manifest.append(
    {
        "sample_id": "PHISH-02",
        "file": "phish_02_brand_m365.eml",
        "category": "Brand Impersonation",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized Microsoft 365 credential harvesting lure",
        "description": "Sender and destination use combosquatting microsoft-security-auth.net",
        "sanitization": "Sanitized to 203.0.113.0/24 TEST-NET-3 IP space",
        "limitations": "Static pattern analysis",
    }
)

# PHISH-03: Typosquatting Brand URL (Apple)
p3 = """Received: from out.spammers.net (out.spammers.net [198.51.100.77])
    by gateway.victim-corp.com (Postfix) with ESMTP id 6Z7B8D34
    for <user@victim-corp.com>; Sat, 31 Oct 2026 12:10:00 +0000
From: "Apple Support" <support@apple-alerts-center.com>
To: <user@victim-corp.com>
Subject: Your Apple ID was locked due to unauthorized logins
Date: Sat, 31 Oct 2026 12:10:00 +0000
Message-ID: <apple.11223@spammers.net>
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Sign in to verify your identity:</p>
<p><a href="http://app1e-login.net/unlock">Verify Apple ID</a></p>
</body></html>"""
write_eml("phish_03_typosquatting_apple.eml", p3)
manifest.append(
    {
        "sample_id": "PHISH-03",
        "file": "phish_03_typosquatting_apple.eml",
        "category": "Deceptive URL / Typosquatting",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized Apple ID typosquatting phishing vector",
        "description": "Typosquatting URL app1e-login.net with edit distance 1 to apple",
        "sanitization": "Domain defanged and documented",
        "limitations": "Requires lookalike heuristics",
    }
)

# PHISH-04: Anchor Text Mismatch (Chase)
p4 = """Received: from node1.phish-network.org (node1.phish-network.org [198.51.100.99])
    by gateway.victim-corp.com (Postfix) with ESMTP id 7A6C7E45
    for <finance@victim-corp.com>; Sat, 31 Oct 2026 12:15:00 +0000
From: "Chase Online Banking" <alerts@secure-banking-notification.com>
To: <finance@victim-corp.com>
Subject: Security Notice: Confirm Your Online Banking Access
Date: Sat, 31 Oct 2026 12:15:00 +0000
Message-ID: <chase.44556@phish-network.org>
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Please log in to your account below:</p>
<p><a href="http://banking-portal-verification.top/auth/login">https://www.chase.com/secure/login</a></p>
</body></html>"""
write_eml("phish_04_anchor_mismatch.eml", p4)
manifest.append(
    {
        "sample_id": "PHISH-04",
        "file": "phish_04_anchor_mismatch.eml",
        "category": "Deceptive URL / Anchor Mismatch",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized financial phishing template with displayed URL mismatch",
        "description": "Anchor text shows chase.com but href points to banking-portal-verification.top (.top TLD)",
        "sanitization": "Sanitized URLs and mock victim addresses",
        "limitations": "Static HTML parser",
    }
)

# PHISH-05: Direct IP Literal & Non-standard Port
p5 = """Received: from bad.direct-host.org (bad.direct-host.org [198.51.100.88])
    by gateway.victim-corp.com (Postfix) with ESMTP id 8B5D6F56
    for <orders@victim-corp.com>; Sat, 31 Oct 2026 12:20:00 +0000
From: "Accounting Dept" <billing@quick-invoices-online.com>
To: <orders@victim-corp.com>
Subject: OVERDUE INVOICE #88219 - Immediate Action Required
Date: Sat, 31 Oct 2026 12:20:00 +0000
Message-ID: <inv.77889@direct-host.org>
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Download your invoice copy directly from our file repository:</p>
<p><a href="http://198.51.100.88:8080/invoices/download?id=88219">Download Statement</a></p>
</body></html>"""
write_eml("phish_05_ip_literal_port.eml", p5)
manifest.append(
    {
        "sample_id": "PHISH-05",
        "file": "phish_05_ip_literal_port.eml",
        "category": "Malicious URL / IP Literal",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized malware delivery email with direct IP and non-standard web port",
        "description": "URL uses direct public IP 198.51.100.88 on port 8080",
        "sanitization": "RFC 5737 TEST-NET-2 IP address",
        "limitations": "Network port static analysis",
    }
)

# PHISH-06: Suspicious Attachment - Double Extension Executable
pe_payload = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00" + b"\x00" * 200
p6 = (
    b"""Received: from mail.fake-invoices.com (mail.fake-invoices.com [198.51.100.33])
    by gateway.victim-corp.com (Postfix) with ESMTP id 9C4E5G67
    for <ap@victim-corp.com>; Sat, 31 Oct 2026 12:25:00 +0000
From: "Vendor Billing" <invoicing@fake-invoices.com>
To: <ap@victim-corp.com>
Subject: Remittance Advice #44921
Date: Sat, 31 Oct 2026 12:25:00 +0000
Message-ID: <rem.123@fake-invoices.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="====PHISH6===="

--====PHISH6====
Content-Type: text/plain; charset="utf-8"

Please find attached the remittance advice for this morning's transfer.

--====PHISH6====
Content-Type: application/pdf; name="remittance_advice_2026.pdf.exe"
Content-Disposition: attachment; filename="remittance_advice_2026.pdf.exe"
Content-Transfer-Encoding: base64

"""
    + base64.b64encode(pe_payload)
    + b"""
--====PHISH6====--"""
)
write_eml("phish_06_double_extension.eml", p6)
manifest.append(
    {
        "sample_id": "PHISH-06",
        "file": "phish_06_double_extension.eml",
        "category": "Suspicious Attachment",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized invoice masquerade malware vector",
        "description": "Attachment declares .pdf.exe double extension with PE magic bytes MZ",
        "sanitization": "Truncated synthetic safe PE header with zero executable code",
        "limitations": "In-memory static signature matching only",
    }
)

# PHISH-07: Suspicious Attachment - OOXML Macro
docm_buf = io.BytesIO()
with zipfile.ZipFile(docm_buf, "w") as zf:
    zf.writestr("[Content_Types].xml", b"<Types></Types>")
    zf.writestr("word/document.xml", b"<xml>PO #991</xml>")
    zf.writestr("word/vbaProject.bin", b"VBA_MACRO_CODE_EMBEDDED")
docm_bytes = docm_buf.getvalue()

p7 = (
    b"""Received: from srv1.po-supply.com (srv1.po-supply.com [198.51.100.55])
    by gateway.victim-corp.com (Postfix) with ESMTP id 0D3F4H78
    for <procurement@victim-corp.com>; Sat, 31 Oct 2026 12:30:00 +0000
From: "Logistics Group" <dispatch@po-supply.com>
To: <procurement@victim-corp.com>
Subject: Purchase Order Signed Document - PO-8820
Date: Sat, 31 Oct 2026 12:30:00 +0000
Message-ID: <po.4455@po-supply.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="====PHISH7===="

--====PHISH7====
Content-Type: text/plain; charset="utf-8"

Enable macros when prompted to view digital signature.

--====PHISH7====
Content-Type: application/vnd.ms-word.document.macroEnabled.12; name="Purchase_Order.docm"
Content-Disposition: attachment; filename="Purchase_Order.docm"
Content-Transfer-Encoding: base64

"""
    + base64.b64encode(docm_bytes)
    + b"""
--====PHISH7====--"""
)
write_eml("phish_07_macro_docm.eml", p7)
manifest.append(
    {
        "sample_id": "PHISH-07",
        "file": "phish_07_macro_docm.eml",
        "category": "Active Content Attachment",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized malicious macro delivery vector",
        "description": "Docm container embedding vbaProject.bin with enable macros prompt",
        "sanitization": "Mock synthetic non-executable VBA container bytes",
        "limitations": "Static OOXML structure inspection",
    }
)

# PHISH-08: Malicious Archive - Path Traversal
zip_traversal_buf = io.BytesIO()
with zipfile.ZipFile(zip_traversal_buf, "w") as zf:
    zf.writestr("../../etc/cron.d/update_script.bat", b"@echo off\r\ncalc.exe")
zip_traversal_bytes = zip_traversal_buf.getvalue()

p8 = (
    b"""Received: from mx.untrusted-files.org (mx.untrusted-files.org [198.51.100.66])
    by gateway.victim-corp.com (Postfix) with ESMTP id 1E2G3I89
    for <it-ops@victim-corp.com>; Sat, 31 Oct 2026 12:35:00 +0000
From: "System Administrator" <admin@untrusted-files.org>
To: <it-ops@victim-corp.com>
Subject: Urgent Patch Script - Deployment Required
Date: Sat, 31 Oct 2026 12:35:00 +0000
Message-ID: <patch.9912@untrusted-files.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="====PHISH8===="

--====PHISH8====
Content-Type: text/plain; charset="utf-8"

Unzip and review the update script.

--====PHISH8====
Content-Type: application/zip; name="urgent_patch.zip"
Content-Disposition: attachment; filename="urgent_patch.zip"
Content-Transfer-Encoding: base64

"""
    + base64.b64encode(zip_traversal_bytes)
    + b"""
--====PHISH8====--"""
)
write_eml("phish_08_archive_traversal.eml", p8)
manifest.append(
    {
        "sample_id": "PHISH-08",
        "file": "phish_08_archive_traversal.eml",
        "category": "Archive Security / Path Traversal",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized directory breakout archive exploit vector",
        "description": "ZIP file with ../../ traversal attempt and executable script",
        "sanitization": "Safe non-destructive calc.exe payload bytes",
        "limitations": "Static zip entry header parser",
    }
)

# PHISH-09: Spoofed Sender Identity (Executive Display Name)
p9 = """Received: from mail.freemail-service.net (mail.freemail-service.net [203.0.113.88])
    by gateway.victim-corp.com (Postfix) with ESMTP id 2F1H2J90
    for <finance-team@victim-corp.com>; Sat, 31 Oct 2026 12:40:00 +0000
From: "Jane Doe <jane.doe@victim-corp.com>" <exec_urgent992@freemail-service.net>
Reply-To: <ceo_private_drop@freemail-service.net>
To: <finance-team@victim-corp.com>
Subject: Quick Task - Are you at your desk right now?
Date: Sat, 31 Oct 2026 12:40:00 +0000
Message-ID: <bec.7766@freemail-service.net>
Content-Type: text/plain; charset="utf-8"

Hi team,

I am in an urgent executive meeting and need a quick wire transfer executed before 1 PM.
Please reply directly to this email so I can send the invoice details.

Thanks,
Jane Doe
Chief Executive Officer"""
write_eml("phish_09_display_spoof_bec.eml", p9)
manifest.append(
    {
        "sample_id": "PHISH-09",
        "file": "phish_09_display_spoof_bec.eml",
        "category": "Spoofed Sender Identity / BEC",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized Business Email Compromise (BEC) executive impersonation",
        "description": "Display name embeds legitimate corporate address while transmitting from freemail with diverted Reply-To",
        "sanitization": "Mock names and RFC 5737 IPs",
        "limitations": "Heuristic header alignment",
    }
)

# PHISH-10: Homoglyph Brand Impersonation URL (Google)
# Cyrillic small letter o (\u043e) in google
p10 = """Received: from node.cloud-share.biz (node.cloud-share.biz [198.51.100.12])
    by gateway.victim-corp.com (Postfix) with ESMTP id 3G0I1K01
    for <team@victim-corp.com>; Sat, 31 Oct 2026 12:45:00 +0000
From: "Google Workspace Drive" <share-notification@cloud-share.biz>
To: <team@victim-corp.com>
Subject: File Shared With You: Q4_Compensation_Strategy.pdf
Date: Sat, 31 Oct 2026 12:45:00 +0000
Message-ID: <drive.1122@cloud-share.biz>
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Jane Doe shared a file with you on Google Drive.</p>
<p><a href="http://g\u043e\u043egle.com.file-download.org/drive/view">View Document</a></p>
</body></html>"""
write_eml("phish_10_homoglyph_url.eml", p10)
manifest.append(
    {
        "sample_id": "PHISH-10",
        "file": "phish_10_homoglyph_url.eml",
        "category": "Homoglyph Brand Impersonation",
        "ground_truth": "PHISHING",
        "provenance": "Sanitized IDN confusable homoglyph cloud share phishing lure",
        "description": "URL uses Cyrillic small o in google.com embedded subdomain",
        "sanitization": "Defanged Unicode string",
        "limitations": "Static Unicode confusable mapping",
    }
)

# ================= BENIGN SAMPLES =================

# BENIGN-01: Internal Corporate Memo
b1 = """Received: from internal-relay.victim-corp.com (internal-relay.victim-corp.com [10.0.1.25])
    by gateway.victim-corp.com (Postfix) with ESMTP id 4A1B2C3D
    for <all-staff@victim-corp.com>; Sat, 31 Oct 2026 09:00:00 +0000
From: "HR Department" <hr@victim-corp.com>
To: <all-staff@victim-corp.com>
Subject: Upcoming Office Holiday Schedule - Winter 2026
Date: Sat, 31 Oct 2026 09:00:00 +0000
Message-ID: <hr.holiday.2026@victim-corp.com>
Content-Type: text/plain; charset="utf-8"

Dear Colleagues,

Please review the upcoming holiday office closure schedule on the internal wiki portal.
The main office will be closed on December 24 and 25.

Best regards,
Human Resources Team"""
write_eml("benign_01_internal_memo.eml", b1)
manifest.append(
    {
        "sample_id": "BENIGN-01",
        "file": "benign_01_internal_memo.eml",
        "category": "Legitimate Internal Communication",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized enterprise HR notification",
        "description": "Standard internal plain-text communication with consistent headers and zero external links",
        "sanitization": "Internal victim-corp.com domain mapping",
        "limitations": "Internal RFC 1918 hops",
    }
)

# BENIGN-02: Legitimate Transaction Receipt
b2 = """Received: from mail.store-payments.example (mail.store-payments.example [198.51.100.111])
    by gateway.victim-corp.com (Postfix) with ESMTP id 5B2C3D4E
    for <employee@victim-corp.com>; Sat, 31 Oct 2026 09:15:00 +0000
From: "Office Supply Store" <receipts@store-payments.example>
To: <employee@victim-corp.com>
Subject: Order Receipt #991204 - Thank you for your purchase
Date: Sat, 31 Oct 2026 09:15:00 +0000
Message-ID: <order.991204@store-payments.example>
Content-Type: text/html; charset="utf-8"

<html><body>
<h2>Your Order Receipt</h2>
<p>Thank you for purchasing office stationery. Your order total is $45.20.</p>
<p>Track your shipment: <a href="https://www.store-payments.example/orders/track?id=991204">Track Order</a></p>
<p>Questions? Contact us at support@store-payments.example.</p>
</body></html>"""
write_eml("benign_02_transaction_receipt.eml", b2)
manifest.append(
    {
        "sample_id": "BENIGN-02",
        "file": "benign_02_transaction_receipt.eml",
        "category": "Legitimate Commercial Transaction",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized e-commerce receipt template",
        "description": "Legitimate transaction confirmation with matching domain HTTPS tracking links",
        "sanitization": "RFC 2606 example domain",
        "limitations": "No active detonation needed",
    }
)

# BENIGN-03: Marketing Newsletter with Unsubscribe Link
b3 = """Received: from delivery.tech-digest-media.example (delivery.tech-digest-media.example [198.51.100.120])
    by gateway.victim-corp.com (Postfix) with ESMTP id 6C3D4E5F
    for <developer@victim-corp.com>; Sat, 31 Oct 2026 09:30:00 +0000
From: "Tech Weekly Digest" <news@tech-digest-media.example>
To: <developer@victim-corp.com>
Subject: Tech Weekly #412: Security Architecture in 2026
Date: Sat, 31 Oct 2026 09:30:00 +0000
Message-ID: <digest.412@tech-digest-media.example>
List-Unsubscribe: <mailto:unsubscribe@tech-digest-media.example?subject=unsubscribe>, <https://www.tech-digest-media.example/unsub>
Content-Type: text/html; charset="utf-8"

<html><body>
<h1>Tech Weekly #412</h1>
<p>Welcome to this week's engineering roundup covering modern defensive protocols.</p>
<p><a href="https://www.tech-digest-media.example/articles/security-architecture-2026">Read Full Article</a></p>
<hr>
<p><small>You received this email because you subscribed to Tech Weekly. <a href="https://www.tech-digest-media.example/unsub?user=developer">Unsubscribe here</a>.</small></p>
</body></html>"""
write_eml("benign_03_newsletter.eml", b3)
manifest.append(
    {
        "sample_id": "BENIGN-03",
        "file": "benign_03_newsletter.eml",
        "category": "Legitimate Newsletter",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized tech newsletter template with RFC 2369 List-Unsubscribe headers",
        "description": "Marketing newsletter with standard opt-out controls and legitimate tracking parameters",
        "sanitization": "Example domain structure",
        "limitations": "Legitimate redirects and tracking URLs",
    }
)

# BENIGN-04: Business Document Sharing (Clean PDF)
clean_pdf_payload = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n164\n%%EOF"

b4 = (
    b"""Received: from mail.partner-corp.example (mail.partner-corp.example [198.51.100.130])
    by gateway.victim-corp.com (Postfix) with ESMTP id 7D4E5F6A
    for <legal@victim-corp.com>; Sat, 31 Oct 2026 09:45:00 +0000
From: "Partner Legal Counsel" <counsel@partner-corp.example>
To: <legal@victim-corp.com>
Subject: Mutual Non-Disclosure Agreement - Fully Executed Copy
Date: Sat, 31 Oct 2026 09:45:00 +0000
Message-ID: <nda.executed.2026@partner-corp.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="====BENIGN4===="

--====BENIGN4====
Content-Type: text/plain; charset="utf-8"

Hi Team,

Attached is the countersigned NDA for our upcoming joint partnership discussions.

Best,
Legal Team

--====BENIGN4====
Content-Type: application/pdf; name="executed_mnda_2026.pdf"
Content-Disposition: attachment; filename="executed_mnda_2026.pdf"
Content-Transfer-Encoding: base64

"""
    + base64.b64encode(clean_pdf_payload)
    + b"""
--====BENIGN4====--"""
)
write_eml("benign_04_pdf_attachment.eml", b4)
manifest.append(
    {
        "sample_id": "BENIGN-04",
        "file": "benign_04_pdf_attachment.eml",
        "category": "Legitimate Document Attachment",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized legal communication with clean PDF document",
        "description": "Valid PDF attachment without JavaScript or launch actions",
        "sanitization": "Synthetic benign PDF structure",
        "limitations": "Static byte header inspection",
    }
)

# BENIGN-05: Mailing List Forwarding (Mailman)
b5 = """Received: from list-server.ietf-open.example (list-server.ietf-open.example [198.51.100.140])
    by gateway.victim-corp.com (Postfix) with ESMTP id 8E5F6A7B
    for <engineer@victim-corp.com>; Sat, 31 Oct 2026 10:00:00 +0000
Received: from mail.contributor.example (mail.contributor.example [198.51.100.145])
    by list-server.ietf-open.example (Mailman) with ESMTP id 9F6A7B8C
    for <protocols-wg@ietf-open.example>; Sat, 31 Oct 2026 09:58:00 +0000
From: "Alice Engineer" <alice@contributor.example>
To: <protocols-wg@ietf-open.example>
Reply-To: <protocols-wg@ietf-open.example>
Subject: [Protocols-WG] RFC Draft review comments on Section 4
Date: Sat, 31 Oct 2026 09:58:00 +0000
Message-ID: <draft.review.42@contributor.example>
List-Id: <protocols-wg.ietf-open.example>
List-Post: <mailto:protocols-wg@ietf-open.example>
Content-Type: text/plain; charset="utf-8"

Hi WG,

I reviewed the latest draft revisions regarding header serialization.
The proposed changes in Section 4.2 look solid and address our interop concerns.

Regards,
Alice"""
write_eml("benign_05_mailing_list.eml", b5)
manifest.append(
    {
        "sample_id": "BENIGN-05",
        "file": "benign_05_mailing_list.eml",
        "category": "Mailing List Distribution",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized open standard working group mailing list message",
        "description": "Standard list distribution with prepended subject tag and list Reply-To",
        "sanitization": "RFC 2606 example domain",
        "limitations": "Mailing lists alter Reply-To and route",
    }
)

# BENIGN-06: Legitimate CRM Support Notification
b6 = """Received: from mailer.desk-support.example (mailer.desk-support.example [198.51.100.150])
    by gateway.victim-corp.com (Postfix) with ESMTP id 0A7B8C9D
    for <client@victim-corp.com>; Sat, 31 Oct 2026 10:15:00 +0000
From: "Enterprise Customer Support" <support@helpdesk.desk-support.example>
Reply-To: <ticket+99812@tickets.desk-support.example>
To: <client@victim-corp.com>
Subject: [Ticket #99812] Your inquiry regarding cloud API quota has been resolved
Date: Sat, 31 Oct 2026 10:15:00 +0000
Message-ID: <ticket.reply.99812@desk-support.example>
Content-Type: text/plain; charset="utf-8"

Hello,

Your support inquiry #99812 has been addressed by our engineering support team.
Your production API rate limit has been elevated as requested.

If you have additional questions, reply directly to this email to update the ticket.

Support Engineering Team"""
write_eml("benign_06_crm_ticket.eml", b6)
manifest.append(
    {
        "sample_id": "BENIGN-06",
        "file": "benign_06_crm_ticket.eml",
        "category": "Legitimate CRM / Helpdesk Notification",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized SaaS CRM ticketing workflow email",
        "description": "Legitimate sub-addressing Reply-To routing into ticketing queue",
        "sanitization": "Desk-support example domains",
        "limitations": "Reply-To divergence is intentional in support systems",
    }
)

# BENIGN-07: Auto-forwarded message preserving DKIM
b7 = """Received: from relay.alumni-forwarding.example (relay.alumni-forwarding.example [198.51.100.160])
    by gateway.victim-corp.com (Postfix) with ESMTP id 1B8C9D0E
    for <employee@victim-corp.com>; Sat, 31 Oct 2026 10:30:00 +0000
Received: from mail.university.example (mail.university.example [198.51.100.165])
    by relay.alumni-forwarding.example with ESMTP id 2C9D0E1F
    for <alumni@alumni-forwarding.example>; Sat, 31 Oct 2026 10:28:00 +0000
From: "Dean of Engineering" <dean@university.example>
To: <alumni@alumni-forwarding.example>
Subject: Annual Faculty Research Symposium Invitation
Date: Sat, 31 Oct 2026 10:28:00 +0000
Message-ID: <symposium.2026@university.example>
Content-Type: text/plain; charset="utf-8"

Dear Alumni,

You are cordially invited to the 2026 Annual Faculty Research Symposium on campus.
We look forward to sharing our latest aerospace engineering breakthroughs.

Sincerely,
Office of the Dean"""
write_eml("benign_07_forwarded_message.eml", b7)
manifest.append(
    {
        "sample_id": "BENIGN-07",
        "file": "benign_07_forwarded_message.eml",
        "category": "Forwarded Legitimate Email",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized university alumni auto-forwarded announcement",
        "description": "Message forwarded across intermediate relay with multiple Received hops",
        "sanitization": "University example domain",
        "limitations": "Intermediate hop breaks SPF without ARC",
    }
)

# BENIGN-08: Multi-Recipient Collaboration Email
b8 = """Received: from mail.corp-collab.example (mail.corp-collab.example [198.51.100.170])
    by gateway.victim-corp.com (Postfix) with ESMTP id 3D0E1F2G
    for <bob@victim-corp.com>; Sat, 31 Oct 2026 10:45:00 +0000
From: "Project Manager" <pm@corp-collab.example>
To: <bob@victim-corp.com>, <charlie@victim-corp.com>
Cc: <lead@corp-collab.example>, <exec@corp-collab.example>
Subject: Re: Sprint 44 Retrospective Summary and Action Items
Date: Sat, 31 Oct 2026 10:45:00 +0000
Message-ID: <collab.sprint44.reply@corp-collab.example>
In-Reply-To: <collab.sprint44.kickoff@corp-collab.example>
References: <collab.sprint44.kickoff@corp-collab.example>
Content-Type: text/plain; charset="utf-8"

Hi Bob and Charlie,

Thanks everyone for contributing to today's retrospective.
The main action items have been captured in our project backlog.

Let's sync up again on Tuesday.

Regards,
Project Management Team"""
write_eml("benign_08_multi_recipient.eml", b8)
manifest.append(
    {
        "sample_id": "BENIGN-08",
        "file": "benign_08_multi_recipient.eml",
        "category": "Legitimate Multi-Recipient Collaboration",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized agile software engineering project correspondence",
        "description": "Threaded collaborative message with multiple To/Cc addresses and In-Reply-To references",
        "sanitization": "RFC 2606 example domain",
        "limitations": "Multiple recipients are common in normal workflow",
    }
)

# BENIGN-09: International Accented Email (ISO-8859-1)
b9 = """Received: from mail.international-partner.example (mail.international-partner.example [198.51.100.180])
    by gateway.victim-corp.com (Postfix) with ESMTP id 4E1F2G3H
    for <import-export@victim-corp.com>; Sat, 31 Oct 2026 11:00:00 +0000
From: =?ISO-8859-1?Q?H=E9l=E8ne_Fran=E7ois?= <helene@international-partner.example>
To: <import-export@victim-corp.com>
Subject: =?ISO-8859-1?Q?Confirmation_d'exp=E9dition_mat=E9riel?=
Date: Sat, 31 Oct 2026 11:00:00 +0000
Message-ID: <intl.expedition.99@international-partner.example>
Content-Type: text/plain; charset="ISO-8859-1"
Content-Transfer-Encoding: quoted-printable

Bonjour,

Nous vous confirmons l'exp=E9dition de votre commande aujourd'hui.
Tous les documents douaniers sont conformes aux exigences r=E9glementaires.

Cordialement,
H=E9l=E8ne Fran=E7ois
Directrice des Op=E9rations""".encode("latin-1")
write_eml("benign_09_international_encoding.eml", b9)
manifest.append(
    {
        "sample_id": "BENIGN-09",
        "file": "benign_09_international_encoding.eml",
        "category": "International Encoded Business Email",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized multilingual European trade communication",
        "description": "Email using RFC 2047 encoded words in Subject/From and ISO-8859-1 accented body",
        "sanitization": "Example international partner domain",
        "limitations": "Character encoding parser validation",
    }
)

# BENIGN-10: Clean Plaintext Notification
b10 = """Received: from server.internal-monitor.victim-corp.com (server.internal-monitor.victim-corp.com [10.0.5.10])
    by gateway.victim-corp.com (Postfix) with ESMTP id 5F2G3H4I
    for <sysadmin@victim-corp.com>; Sat, 31 Oct 2026 11:15:00 +0000
From: "Cron Daemon" <daemon@internal-monitor.victim-corp.com>
To: <sysadmin@victim-corp.com>
Subject: Cron <backup@storage-01> /usr/local/bin/nightly-backup.sh completed
Date: Sat, 31 Oct 2026 11:15:00 +0000
Message-ID: <cron.backup.1002@internal-monitor.victim-corp.com>
Content-Type: text/plain; charset="utf-8"

Nightly database backup completed successfully.
Total volume archived: 142 GB.
Zero verification errors detected."""
write_eml("benign_10_clean_plaintext.eml", b10)
manifest.append(
    {
        "sample_id": "BENIGN-10",
        "file": "benign_10_clean_plaintext.eml",
        "category": "Clean System Notification",
        "ground_truth": "BENIGN",
        "provenance": "Sanitized system daemon status alert",
        "description": "Pure plaintext notification with zero URLs, zero attachments, and matching internal domain",
        "sanitization": "Internal victim-corp.com domain",
        "limitations": "Internal monitoring script",
    }
)

manifest_path = os.path.join(corpus_dir, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)

phish_cnt = sum(1 for m in manifest if m["ground_truth"] == "PHISHING")
benign_cnt = sum(1 for m in manifest if m["ground_truth"] == "BENIGN")
print(
    f"Successfully generated validation corpus: {len(manifest)} samples ({phish_cnt} phishing, {benign_cnt} benign)"
)
