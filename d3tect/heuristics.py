"""
Advanced local phishing heuristics and deep payload inspection:
  1. Lookalike / Homograph / Typosquatting / Combo-squatting domain detection
  2. Social-Engineering & Urgency NLP heuristics + Executive Threat Briefing generator
  3. Deep in-memory attachment inspection (.zip/.tar unpacking, double extensions,
     Office VBA macros & remote template injection, HTML smuggling & credential forms)
"""

import hashlib
import io
import re
import tarfile
import zipfile
from urllib.parse import urlparse

from .qr import decode_qr_png_bytes

# Curated high-value phishing target brands and their official registrable domains
PROTECTED_BRANDS: dict[str, set[str]] = {
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "msn.com", "azure.com", "windows.net", "aka.ms"},
    "google": {"google.com", "gmail.com", "youtube.com", "googleapis.com", "gstatic.com", "googlevideo.com", "g.co", "blogblog.com"},
    "apple": {"apple.com", "icloud.com", "me.com", "mzstatic.com", "cdn-apple.com"},
    "paypal": {"paypal.com", "paypalobjects.com", "venmo.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com", "aws.amazon.com", "a2z.com", "primevideo.com"},
    "netflix": {"netflix.com", "nflxext.com", "nflxso.net"},
    "meta": {"facebook.com", "instagram.com", "whatsapp.com", "meta.com", "fb.com", "messenger.com"},
    "linkedin": {"linkedin.com", "licdn.com", "lnkd.in"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "chase": {"chase.com", "jpmorgan.com", "jpmorganchase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "citibank": {"citi.com", "citibank.com", "citigroup.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "stripe": {"stripe.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "adobe": {"adobe.com", "adobelogin.com"},
    "zoom": {"zoom.us", "zoom.com"},
    "slack": {"slack.com"},
    "github": {"github.com", "githubusercontent.com", "github.io"},
    "discord": {"discord.com", "discordapp.com", "discord.gg"},
    "telegram": {"telegram.org", "t.me"},
    "steam": {"steampowered.com", "steamcommunity.com"},
}

ALL_OFFICIAL_DOMAINS: set[str] = set()
for _doms in PROTECTED_BRANDS.values():
    ALL_OFFICIAL_DOMAINS.update(_doms)

# Confusable Unicode and leetspeak character mapping to ASCII skeleton
CONFUSABLE_CHAR_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
        # Cyrillic / Greek homoglyphs
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ν": "v",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "κ": "k",
    }
)

RISKY_EXEC_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".com", ".msi", ".msp",
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".apk",
    ".docm", ".xlsm", ".pptm", ".one", ".reg", ".dll", ".cpl",
}

DOUBLE_EXT_REGEX = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|jpeg|png|csv|rtf)"
    r"\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|com|pif|msi|jar|iso)$",
    re.IGNORECASE,
)


def get_registrable_domain(hostname: str) -> str:
    """Return the registrable root domain (e.g. login.sub.example.co.uk -> example.co.uk)."""
    if not hostname:
        return ""
    host = hostname.lower().strip(".")
    parts = host.split(".")
    if (
        len(parts) >= 3
        and len(parts[-1]) == 2
        and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}
    ):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _skeletonize(label: str) -> str:
    s = label.lower()
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    s = s.translate(CONFUSABLE_CHAR_MAP)
    return re.sub(r"[^a-z0-9]", "", s)


def _damerau_levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return abs(la - lb)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def analyze_domain_lookalike(hostname: str) -> dict:
    """
    Inspect a hostname for IDN Punycode homographs, typosquatting, combo-squatting,
    and deceptive brand subdomains.
    """
    host = (hostname or "").lower().strip(".")
    reg_domain = get_registrable_domain(host)
    base_result = {
        "hostname": host,
        "registrable_domain": reg_domain,
        "unicode_domain": host,
        "is_suspicious": False,
        "technique": "",
        "impersonated_brand": "",
        "severity": "none",
        "summary": "",
    }
    if not host or "." not in host or reg_domain in ALL_OFFICIAL_DOMAINS:
        return base_result

    # 1. Decode IDN Punycode (xn--) if present
    is_punycode = "xn--" in host
    unicode_host = host
    if is_punycode:
        try:
            unicode_host = host.encode("ascii").decode("idna")
            base_result["unicode_domain"] = unicode_host
        except Exception:
            pass

    reg_sld = reg_domain.split(".")[0]
    unicode_reg_sld = get_registrable_domain(unicode_host).split(".")[0]
    skeleton_sld = _skeletonize(unicode_reg_sld)

    # Check if Punycode/Unicode domain impersonates a brand or mixes scripts
    if is_punycode:
        for brand in PROTECTED_BRANDS:
            if brand in skeleton_sld or _damerau_levenshtein(skeleton_sld, brand) <= 1:
                return {
                    **base_result,
                    "is_suspicious": True,
                    "technique": "idn_homograph",
                    "impersonated_brand": brand,
                    "severity": "high",
                    "summary": (
                        f"IDN Punycode homograph domain '{host}' (renders as '{unicode_host}') "
                        f"impersonates {brand.title()}"
                    ),
                }
        return {
            **base_result,
            "is_suspicious": True,
            "technique": "idn_punycode",
            "impersonated_brand": "",
            "severity": "medium",
            "summary": f"Internationalized Punycode domain '{host}' ('{unicode_host}') — verify for homograph spoofing",
        }

    # 2. Check typosquatting / character substitution & combo-squatting against protected brands
    tokens = [t for t in re.split(r"[-_.]", reg_sld) if t]
    sub_prefix = host[: -len(reg_domain)].rstrip(".") if host.endswith(reg_domain) else ""

    for brand, official_domains in PROTECTED_BRANDS.items():
        if reg_domain in official_domains:
            continue

        # Exact skeleton match on main SLD (e.g. micr0soft.com -> microsoft, paypa1.com -> paypal)
        if skeleton_sld == brand and reg_sld != brand:
            return {
                **base_result,
                "is_suspicious": True,
                "technique": "typosquatting",
                "impersonated_brand": brand,
                "severity": "high",
                "summary": f"Lookalike typosquatted domain '{reg_domain}' substitutes characters to impersonate {brand.title()}",
            }

        # Token inside hyphenated domain is a leetspeak substitution (e.g. micr0soft-verify.com)
        for tok in tokens:
            tok_skel = _skeletonize(tok)
            if tok_skel == brand and tok != brand:
                return {
                    **base_result,
                    "is_suspicious": True,
                    "technique": "typosquatting",
                    "impersonated_brand": brand,
                    "severity": "high",
                    "summary": f"Lookalike domain '{reg_domain}' uses character substitution ('{tok}') to impersonate {brand.title()}",
                }

        # Edit distance == 1 on brand >= 5 chars (e.g. paypaI.com, linkedln.com, microsfot.com)
        if len(brand) >= 5 and _damerau_levenshtein(reg_sld, brand) == 1:
            return {
                **base_result,
                "is_suspicious": True,
                "technique": "typosquatting",
                "impersonated_brand": brand,
                "severity": "high",
                "summary": f"Typosquatted domain '{reg_domain}' is 1 edit away from '{brand}'",
            }

        # Combo-squatting: brand name combined with phishing lures in SLD (e.g. microsoft-security.org)
        if brand in tokens or (len(brand) >= 5 and brand in reg_sld):
            return {
                **base_result,
                "is_suspicious": True,
                "technique": "combosquatting",
                "impersonated_brand": brand,
                "severity": "high",
                "summary": f"Combo-squatted domain '{reg_domain}' embeds brand '{brand.title()}' on an unverified domain",
            }

        # Subdomain spoofing (e.g. login.microsoft.com.session-check.xyz)
        if sub_prefix and (brand in sub_prefix.split(".") or f"{brand}.com" in sub_prefix):
            return {
                **base_result,
                "is_suspicious": True,
                "technique": "subdomain_spoof",
                "impersonated_brand": brand,
                "severity": "high",
                "summary": f"Deceptive subdomain '{host}' places '{brand.title()}' in front of unrelated root domain '{reg_domain}'",
            }

    return base_result


# ---------------- Social-Engineering & Urgency NLP Heuristics ----------------
NLP_TACTIC_PATTERNS: dict[str, tuple[int, list[tuple[str, re.Pattern]]]] = {
    "Urgency & Coercion": (
        22,
        [
            ("Immediate action required", re.compile(r"\b(immediate(?:ly)?\s+action|action\s+required|urgent\s+action)\b", re.I)),
            ("24/48-hour deadline pressure", re.compile(r"\bwithin\s+(?:24|48|12)\s*hours?\b", re.I)),
            ("Account suspension threat", re.compile(r"\b(account\s+(?:will\s+be\s+)?(?:suspended|locked|terminated|deactivated|restricted)|prevent\s+suspension)\b", re.I)),
            ("Final notice / expiration", re.compile(r"\b(final\s+notice|final\s+warning|expires?\s+today|immediately\s+to\s+avoid)\b", re.I)),
        ],
    ),
    "Credential & MFA Harvesting": (
        25,
        [
            ("Password / credential verification lure", re.compile(r"\b(verify\s+your\s+(?:account|password|identity|session|credentials)|validate\s+your\s+mailbox|keep\s+same\s+password)\b", re.I)),
            ("Unusual sign-in / security alert lure", re.compile(r"\b(unusual\s+sign-?in|unauthorized\s+login|suspicious\s+login\s+attempt|security\s+alert)\b", re.I)),
            ("QR code scan prompt (Quishing)", re.compile(r"\b(scan\s+the\s+qr\s+code|use\s+your\s+camera\s+to\s+scan|qr\s+code\s+below\s+to\s+(?:verify|sign\s+in))\b", re.I)),
        ],
    ),
    "Financial / BEC Lure": (
        25,
        [
            ("Wire transfer / banking change request", re.compile(r"\b(urgent\s+wire\s+transfer|updated?\s+bank(?:ing)?\s+details|change\s+of\s+direct\s+deposit|new\s+ach\s+routing)\b", re.I)),
            ("Gift card / executive request lure", re.compile(r"\b(purchase\s+gift\s+cards?|apple\s+gift\s+cards?|steam\s+cards?|are\s+you\s+available\s+right\s+now)\b", re.I)),
            ("Overdue invoice / payment lure", re.compile(r"\b(overdue\s+invoice|unpaid\s+invoice\s+attached|remittance\s+advice)\b", re.I)),
        ],
    ),
}

ZERO_WIDTH_REGEX = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
HIDDEN_CSS_REGEX = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px)?|opacity\s*:\s*0(?:\.0+)?)\b",
    re.I,
)


def analyze_social_engineering_nlp(subject: str, body_text: str, html_raw: str = "") -> dict:
    """Detect psychological manipulation, urgency, BEC cues, and text obfuscation tricks."""
    combined = f"{subject or ''}\n{body_text or ''}"
    score = 0
    tactics: list[str] = []
    matches: list[dict] = []
    obfuscation_flags: list[str] = []

    for tactic_name, (weight, rules) in NLP_TACTIC_PATTERNS.items():
        tactic_hit = False
        for label, pattern in rules:
            m = pattern.search(combined)
            if m:
                tactic_hit = True
                snippet = m.group(0).strip()
                matches.append({"tactic": tactic_name, "label": label, "excerpt": snippet})
                score += weight // 2
        if tactic_hit:
            tactics.append(tactic_name)
            score += weight // 2

    zw_hits = len(ZERO_WIDTH_REGEX.findall(combined))
    if zw_hits >= 3:
        score += 20
        flag = f"Contains {zw_hits} invisible zero-width Unicode characters (filter evasion technique)"
        obfuscation_flags.append(flag)
        tactics.append("Text Evasion / Obfuscation")

    if html_raw and len(HIDDEN_CSS_REGEX.findall(html_raw)) >= 2:
        score += 15
        flag = "HTML body contains multiple hidden CSS blocks (display:none / font-size:0)"
        obfuscation_flags.append(flag)
        if "Text Evasion / Obfuscation" not in tactics:
            tactics.append("Text Evasion / Obfuscation")

    score = min(100, score)
    if score >= 50:
        level = "high"
    elif score >= 20:
        level = "moderate"
    else:
        level = "low"

    return {
        "score": score,
        "level": level,
        "tactics": tactics,
        "matches": matches,
        "obfuscation_flags": obfuscation_flags,
    }


# ---------------- Deep Attachment & Payload Inspection ----------------
OFFICE_OOXML_EXTENSIONS = {".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".pptx", ".pptm"}
LEGACY_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

HTML_FORM_ACTION_REGEX = re.compile(r"<form\b[^>]*\baction\s*=\s*['\"]?([^'\"\s>]+)", re.I)
HTML_PASSWORD_INPUT_REGEX = re.compile(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", re.I)
HTML_SMUGGLING_PATTERNS = [
    ("JavaScript Blob creation", re.compile(r"\bnew\s+Blob\s*\(", re.I)),
    ("Object URL download trigger", re.compile(r"\bURL\.createObjectURL\s*\(", re.I)),
    ("Base64 payload decoding (atob)", re.compile(r"\batob\s*\(", re.I)),
    ("Binary typed array construction", re.compile(r"\bUint8Array\s*\(", re.I)),
    ("Obfuscated eval / fromCharCode", re.compile(r"\b(?:eval\s*\(|String\.fromCharCode\s*\()", re.I)),
]
EXTERNAL_REL_REGEX = re.compile(
    r'<Relationship\b[^>]*TargetMode\s*=\s*["\']External["\'][^>]*>', re.I
)
REL_TARGET_REGEX = re.compile(r'Target\s*=\s*["\']([^"\']+)["\']', re.I)
REL_TYPE_REGEX = re.compile(r'Type\s*=\s*["\']([^"\']+)["\']', re.I)


def inspect_attachment_payload(filename: str, content_type: str, raw_bytes: bytes) -> dict:
    """
    Perform deep in-memory payload analysis on an attachment:
      - Double-extension & RLO filename spoofing
      - In-memory .zip / .tar unpacking, encrypted archive detection, inner SHA-256 hashing
      - Office VBA/XLM macro detection & Remote Template Injection (.rels External targets)
      - HTML / SVG attachment credential-form & JavaScript payload smuggling detection
      - QR Code ("Quishing") decoding if the attachment is a PNG image
    """
    fname = filename or "unnamed_attachment"
    lower_name = fname.lower()
    ext = "." + lower_name.rsplit(".", 1)[-1] if "." in lower_name else ""

    findings: list[str] = []
    archive_files: list[dict] = []
    extracted_urls: list[str] = []
    macro_detected = False
    remote_template_urls: list[str] = []
    html_smuggling_indicators: list[str] = []
    is_encrypted_archive = False
    is_double_ext = bool(DOUBLE_EXT_REGEX.search(fname))
    has_rlo = "\u202e" in fname
    qr_decoded_url: str | None = None

    if has_rlo:
        findings.append(f"Filename '{fname}' contains Unicode Right-to-Left Override (RLO) spoofing character")
    if is_double_ext:
        findings.append(f"Deceptive double file extension detected in '{fname}'")

    # 1. Check if PNG image attachment contains a QR code
    if (ext == ".png" or content_type == "image/png") and raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        qr_val = decode_qr_png_bytes(raw_bytes)
        if qr_val:
            qr_decoded_url = qr_val
            findings.append(f"QR code inside image '{fname}' decodes to: {qr_val}")
            if qr_val.lower().startswith(("http://", "https://", "www.")):
                extracted_urls.append(qr_val)

    # 2. Office OOXML Macro & Remote Template Injection inspection (before generic zip listing)
    if ext in OFFICE_OOXML_EXTENSIONS and raw_bytes.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                names = zf.namelist()
                for entry in names:
                    elower = entry.lower()
                    if (
                        elower.endswith("vbaproject.bin")
                        or "macrosheets/" in elower
                        or "activex/" in elower
                    ):
                        macro_detected = True
                    if elower.endswith(".rels"):
                        try:
                            rel_xml = zf.read(entry).decode("utf-8", errors="ignore")
                            for tag in EXTERNAL_REL_REGEX.findall(rel_xml):
                                rtype = (REL_TYPE_REGEX.search(tag) or [None, ""])[1].lower()
                                rtarget = (REL_TARGET_REGEX.search(tag) or [None, ""])[1].strip()
                                if rtarget and any(
                                    k in rtype for k in ("attachedtemplate", "oleobject", "frame")
                                ):
                                    remote_template_urls.append(rtarget)
                                    extracted_urls.append(rtarget)
                        except Exception:
                            pass
            if macro_detected:
                findings.append(f"Office document '{fname}' contains embedded VBA/XLM macros (vbaProject.bin)")
            if remote_template_urls:
                findings.append(
                    f"Office document '{fname}' uses Remote Template/OLE Injection pointing to: {', '.join(remote_template_urls[:2])}"
                )
        except Exception:
            pass

    # 3. Legacy OLE2 Office macro detection (.doc, .xls, .ppt)
    elif raw_bytes.startswith(LEGACY_OLE_MAGIC):
        markers = [b"_VBA_PROJECT", b"VBAProject", b"AutoOpen", b"Document_Open", b"Workbook_Open", b"WScript.Shell"]
        hits = [m.decode("ascii") for m in markers if m in raw_bytes]
        if hits:
            macro_detected = True
            findings.append(
                f"Legacy Office OLE2 file '{fname}' contains macro execution indicators ({', '.join(hits[:3])})"
            )

    # 4. In-Memory .zip archive inspection
    elif (ext == ".zip" or content_type in ("application/zip", "application/x-zip-compressed")) and raw_bytes.startswith(b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                for zinfo in zf.infolist()[:40]:
                    if zinfo.is_dir():
                        continue
                    inner_name = zinfo.filename
                    inner_lower = inner_name.lower()
                    inner_ext = "." + inner_lower.rsplit(".", 1)[-1] if "." in inner_lower else ""
                    encrypted = bool(zinfo.flag_bits & 0x1)
                    if encrypted:
                        is_encrypted_archive = True
                    inner_risky = inner_ext in RISKY_EXEC_EXTENSIONS
                    inner_double = bool(DOUBLE_EXT_REGEX.search(inner_name))
                    inner_sha256 = ""

                    if not encrypted and 0 < zinfo.file_size <= 15 * 1024 * 1024:
                        try:
                            inner_bytes = zf.read(zinfo.filename)
                            inner_sha256 = hashlib.sha256(inner_bytes).hexdigest()
                        except Exception:
                            pass

                    archive_files.append(
                        {
                            "filename": inner_name,
                            "size_bytes": zinfo.file_size,
                            "extension": inner_ext,
                            "encrypted": encrypted,
                            "is_risky_ext": inner_risky,
                            "is_double_ext": inner_double,
                            "sha256": inner_sha256,
                            "virustotal": None,
                        }
                    )
                    if inner_double:
                        findings.append(
                            f"Archive '{fname}' hides double-extension file '{inner_name}'"
                        )
                    elif inner_risky:
                        findings.append(
                            f"Archive '{fname}' contains executable/script payload '{inner_name}' ({inner_ext})"
                        )
                if is_encrypted_archive:
                    findings.append(
                        f"Archive '{fname}' is password-protected/encrypted (common AV evasion technique)"
                    )
        except Exception as exc:
            findings.append(f"Malformed or unreadable .zip structure in '{fname}': {exc}")

    # 5. In-Memory .tar / .tar.gz archive inspection
    elif ext in (".tar", ".gz", ".tgz") or "tar" in content_type:
        try:
            with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
                for member in tf.getmembers()[:40]:
                    if not member.isfile():
                        continue
                    inner_name = member.name
                    inner_lower = inner_name.lower()
                    inner_ext = "." + inner_lower.rsplit(".", 1)[-1] if "." in inner_lower else ""
                    inner_risky = inner_ext in RISKY_EXEC_EXTENSIONS
                    inner_double = bool(DOUBLE_EXT_REGEX.search(inner_name))
                    inner_sha256 = ""
                    if 0 < member.size <= 15 * 1024 * 1024:
                        try:
                            fobj = tf.extractfile(member)
                            if fobj:
                                inner_sha256 = hashlib.sha256(fobj.read()).hexdigest()
                        except Exception:
                            pass
                    archive_files.append(
                        {
                            "filename": inner_name,
                            "size_bytes": member.size,
                            "extension": inner_ext,
                            "encrypted": False,
                            "is_risky_ext": inner_risky,
                            "is_double_ext": inner_double,
                            "sha256": inner_sha256,
                            "virustotal": None,
                        }
                    )
                    if inner_double or inner_risky:
                        findings.append(
                            f"Archive '{fname}' contains risky inner file '{inner_name}'"
                        )
        except Exception:
            pass

    # 6. HTML / SVG Attachment Smuggling & Credential Form Inspection
    if ext in (".html", ".htm", ".xhtml", ".svg") or content_type in ("text/html", "application/xhtml+xml", "image/svg+xml"):
        text = raw_bytes.decode("utf-8", errors="ignore")
        if HTML_PASSWORD_INPUT_REGEX.search(text):
            msg = f"HTML attachment '{fname}' contains an embedded <input type='password'> credential harvesting form"
            html_smuggling_indicators.append("Embedded password input field")
            findings.append(msg)

        for action_url in HTML_FORM_ACTION_REGEX.findall(text):
            if action_url.lower().startswith(("http://", "https://")):
                extracted_urls.append(action_url)
                html_smuggling_indicators.append(f"External form action: {action_url[:80]}")
                findings.append(f"HTML attachment '{fname}' submits form data to {action_url[:80]}")

        smuggle_hits = []
        for label, pat in HTML_SMUGGLING_PATTERNS:
            if pat.search(text):
                smuggle_hits.append(label)
        if len(smuggle_hits) >= 2:
            html_smuggling_indicators.extend(smuggle_hits)
            findings.append(
                f"HTML Smuggling indicators in '{fname}': {', '.join(smuggle_hits)}"
            )

    return {
        "is_double_ext": is_double_ext,
        "has_rlo": has_rlo,
        "is_encrypted_archive": is_encrypted_archive,
        "macro_detected": macro_detected,
        "remote_template_urls": remote_template_urls,
        "html_smuggling_indicators": html_smuggling_indicators,
        "qr_decoded_url": qr_decoded_url,
        "archive_files": archive_files,
        "extracted_urls": extracted_urls,
        "findings": findings,
    }


def generate_executive_summary(report: dict, verdict: str, risk_score: int) -> str:
    """Build a concise, plain-English analyst briefing summarizing the email's threat posture."""
    if report.get("kind") == "quick_ioc":
        target = report.get("target", "the indicator")
        return (
            f"Direct IOC inspection for '{target}' concluded with a {verdict.upper()} verdict "
            f"(Risk Score: {risk_score}/100)."
        )

    meta = report.get("meta", {})
    sender = meta.get("from_email") or meta.get("from_raw") or "an unknown sender"
    highlights: list[str] = []

    auth = report.get("auth", {})
    failed_auth = [k.upper() for k, v in auth.items() if v in ("fail", "hardfail", "softfail")]
    if failed_auth:
        highlights.append(f"failed email authentication ({', '.join(failed_auth)})")

    lookalikes = [
        d["summary"]
        for d in report.get("domain_intel", [])
        if d.get("lookalike", {}).get("is_suspicious")
    ]
    if lookalikes:
        highlights.append(f"lookalike domain spoofing ({lookalikes[0]})")

    nrds = [
        f"{d['domain']} (registered {d['rdap']['age_days']}d ago)"
        for d in report.get("domain_intel", [])
        if (d.get("rdap") or {}).get("age_days") is not None and d["rdap"]["age_days"] <= 30
    ]
    if nrds:
        highlights.append(f"newly registered domain(s): {', '.join(nrds)}")

    qrs = report.get("qr_codes", [])
    if qrs:
        highlights.append(f"{len(qrs)} embedded QR code(s) ('Quishing' vector)")

    redirects = [
        u for u in report.get("url_results", []) if (u.get("redirects") or {}).get("hop_count", 0) > 0
    ]
    if redirects:
        highlights.append(f"{len(redirects)} redirected/shortened URL(s)")

    nlp = report.get("nlp_analysis", {})
    if nlp.get("tactics"):
        highlights.append(f"social-engineering cues ({', '.join(nlp['tactics'])})")

    att_findings = []
    for att in report.get("attachments", []):
        deep = att.get("deep_inspection") or {}
        att_findings.extend(deep.get("findings", []))
    if att_findings:
        highlights.append(f"suspicious attachment payload ({att_findings[0]})")

    if verdict == "malicious":
        lead = f"HIGH-RISK PHISHING / MALWARE ALERT ({risk_score}/100): This message from '{sender}' exhibits strong malicious indicators"
        action = "Recommended Action: Quarantine immediately. Do not click links, scan QR codes, or open attachments."
    elif verdict == "suspicious":
        lead = f"CAUTION — SUSPICIOUS EMAIL ({risk_score}/100): This message from '{sender}' triggered multiple anomaly signals"
        action = "Recommended Action: Verify sender identity out-of-band before interacting with any links or files."
    else:
        lead = f"LOW RISK / CLEAN ({risk_score}/100): No malicious threat intelligence hits or spoofing anomalies were detected in this message from '{sender}'"
        action = "Recommended Action: Standard caution applies."

    if highlights:
        return f"{lead}, including {'; '.join(highlights)}. {action}"
    return f"{lead}. {action}"
