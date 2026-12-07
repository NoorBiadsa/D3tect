"""Email (.eml / raw RFC822) parsing, URL/IP harvesting, QR decoding, deep attachment inspection, and header analysis."""

import base64
import hashlib
import ipaddress
import re
import socket
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

from .heuristics import (
    analyze_domain_lookalike,
    analyze_social_engineering_nlp,
    get_registrable_domain,
    inspect_attachment_payload,
)
from .qr import (
    DATA_IMAGE_REGEX,
    HtmlImageExtractor,
    decode_qr_png_bytes,
    extract_qr_from_generator_url,
)

URL_REGEX = re.compile(r'(?:https?://|www\.)[^\s<>"\']+', re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_REGEX = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
EMAIL_IN_TEXT_REGEX = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
DOMAIN_LIKE_REGEX = re.compile(
    r"^(?:https?://)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?:[/:?#].*)?$"
)
TRAILING_JUNK = ".,;:!?)]}'\""

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".com", ".msi", ".msp",
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".apk",
    ".docm", ".xlsm", ".pptm", ".one", ".reg", ".dll", ".cpl",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".bz2", ".xz"}


class HrefParser(HTMLParser):
    """Collects every link (with visible anchor text) and readable text from an HTML body."""

    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.anchor_details: list[dict] = []
        self._current_href: str | None = None
        self._current_anchor_chunks: list[str] = []
        self._text_chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        tag_lower = tag.lower()
        if tag_lower in ("script", "style", "head"):
            self._skip_depth += 1
        if tag_lower in ("br", "p", "div", "tr", "li"):
            self._text_chunks.append("\n")
        if tag_lower in ("a", "area"):
            for name, value in attrs:
                if name and name.lower() == "href" and value:
                    href = value.strip()
                    self.links.append(href)
                    if tag_lower == "a":
                        self._current_href = href
                        self._current_anchor_chunks = []

    def handle_endtag(self, tag):
        tag_lower = tag.lower()
        if tag_lower in ("script", "style", "head") and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag_lower == "a" and self._current_href is not None:
            anchor_text = " ".join("".join(self._current_anchor_chunks).split())
            self.anchor_details.append({"href": self._current_href, "text": anchor_text})
            self._current_href = None
            self._current_anchor_chunks = []

    def handle_data(self, data):
        if self._skip_depth == 0 and data:
            self._text_chunks.append(data)
        if self._current_href is not None and data:
            self._current_anchor_chunks.append(data)

    def get_readable_text(self) -> str:
        raw = "".join(self._text_chunks)
        lines = [" ".join(line.split()) for line in raw.splitlines()]
        cleaned = "\n".join(line for line in lines if line)
        return cleaned


def parse_eml_file(file_path: str) -> EmailMessage | None:
    """Parse an .eml file from disk into an EmailMessage."""
    with open(file_path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def parse_eml_bytes(raw_bytes: bytes) -> EmailMessage:
    """Parse raw RFC822/.eml bytes into an EmailMessage."""
    return BytesParser(policy=policy.default).parsebytes(raw_bytes)


def get_part_text(part) -> str:
    """Decode a part using its declared charset; fall back to lenient decoding."""
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="ignore")
        return str(content)
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="ignore")


def normalize_url(url: str) -> str:
    url = url.strip().rstrip(TRAILING_JUNK)
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def _registrable_tail(host: str | None) -> str:
    return get_registrable_domain(host or "")


def extract_qr_codes_from_message(msg: EmailMessage) -> list[dict]:
    """
    Scan inline HTML <img> tags (data URIs and QR generator links) and inline MIME image parts
    for QR Code Phishing ("Quishing") payloads.
    """
    qr_findings: list[dict] = []
    seen_payloads: set[str] = set()

    def record_qr(source: str, payload: str):
        norm = payload.strip()
        if not norm or norm in seen_payloads:
            return
        seen_payloads.add(norm)
        url_val = normalize_url(norm) if norm.lower().startswith(("http://", "https://", "www.")) else ""
        qr_findings.append({"source": source, "payload": norm, "url": url_val})

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()

        if ctype == "text/html" and disp != "attachment":
            html_text = get_part_text(part)
            img_parser = HtmlImageExtractor()
            try:
                img_parser.feed(html_text)
            except Exception:
                pass
            for img in img_parser.images:
                src = img["src"]
                m_data = DATA_IMAGE_REGEX.match(src)
                if m_data:
                    try:
                        raw_img = base64.b64decode(m_data.group(2))
                        decoded = decode_qr_png_bytes(raw_img)
                        if decoded:
                            record_qr("Inline HTML Data-URI QR Image", decoded)
                    except Exception:
                        pass
                elif src.lower().startswith(("http://", "https://")):
                    gen_payload = extract_qr_from_generator_url(src)
                    if gen_payload:
                        record_qr("Remote QR Generator Image", gen_payload)

        elif ctype == "image/png":
            raw_bytes = part.get_payload(decode=True) or b""
            if raw_bytes:
                decoded = decode_qr_png_bytes(raw_bytes)
                if decoded:
                    fname = part.get_filename() or part.get("Content-ID") or "inline_qr.png"
                    record_qr(f"QR Image ({fname})", decoded)

    return qr_findings


def extract_url_details(
    msg: EmailMessage,
    extra_pairs: list[tuple[str, str, str]] | None = None,
) -> tuple[list[str], dict[str, dict], list[str]]:
    """
    Pull URLs from text/plain, text/html, QR codes, and attachments (deduplicated, in order).
    Returns (urls, url_meta_by_url, deceptive_warnings).
    """
    found_pairs: list[tuple[str, str, str]] = []  # (raw_url, anchor_text, part_source)

    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue

        ctype = part.get_content_type()
        if ctype == "text/plain":
            text = get_part_text(part)
            for match in URL_REGEX.findall(text):
                found_pairs.append((match, "", "text/plain"))
        elif ctype == "text/html":
            html_text = get_part_text(part)
            parser = HrefParser()
            try:
                parser.feed(html_text)
            except Exception:
                pass
            if parser.anchor_details:
                for item in parser.anchor_details:
                    found_pairs.append((item["href"], item["text"], "html <a href>"))
            for link in parser.links:
                found_pairs.append((link, "", "html href"))
            for match in URL_REGEX.findall(parser.get_readable_text()):
                found_pairs.append((match, "", "html text"))

    if extra_pairs:
        found_pairs.extend(extra_pairs)

    urls: list[str] = []
    meta: dict[str, dict] = {}
    deceptive_warnings: list[str] = []

    for raw, anchor_text, source in found_pairs:
        url = normalize_url(raw)
        if not url.lower().startswith(("http://", "https://")):
            continue

        parsed = urlparse(url)
        actual_host = (parsed.hostname or "").lower()
        lookalike = analyze_domain_lookalike(actual_host)

        if url not in meta:
            urls.append(url)
            meta[url] = {
                "url": url,
                "hostname": actual_host,
                "registrable_domain": get_registrable_domain(actual_host),
                "anchors": [],
                "sources": [source],
                "deceptive": False,
                "lookalike": lookalike,
            }
        else:
            if source not in meta[url]["sources"]:
                meta[url]["sources"].append(source)

        if anchor_text and anchor_text not in meta[url]["anchors"]:
            meta[url]["anchors"].append(anchor_text[:160])
            candidate = anchor_text.strip().rstrip("/")
            m = DOMAIN_LIKE_REGEX.match(candidate)
            if m and " " not in candidate:
                claimed_host = m.group(1).lower()
                if (
                    claimed_host
                    and actual_host
                    and _registrable_tail(claimed_host) != _registrable_tail(actual_host)
                ):
                    meta[url]["deceptive"] = True
                    warning = (
                        f"Deceptive link text '{anchor_text[:80]}' actually points to '{actual_host}'"
                    )
                    if warning not in deceptive_warnings:
                        deceptive_warnings.append(warning)

    return urls, meta, deceptive_warnings


def extract_urls(msg: EmailMessage) -> list[str]:
    """Pull URLs from text/plain, text/html, and embedded QR codes (deduplicated, in order)."""
    qrs = extract_qr_codes_from_message(msg)
    extra = [(q["url"], "", f"QR Code ({q['source']})") for q in qrs if q.get("url")]
    urls, _, _ = extract_url_details(msg, extra_pairs=extra)
    return urls


def is_public_ip(ip_str: str) -> str | None:
    """Return normal string form if ip_str is a valid public (global) IP, else None."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_global:
            return str(ip_obj)
    except ValueError:
        pass
    return None


def find_ips_in_text(text: str) -> list[str]:
    """Extract candidate IPv4 and IPv6 addresses from arbitrary text."""
    candidates = IPV4_REGEX.findall(text) + IPV6_REGEX.findall(text)
    public_ips = []
    for cand in candidates:
        valid = is_public_ip(cand)
        if valid:
            public_ips.append(valid)
    return public_ips


def extract_ips(msg: EmailMessage, urls: list[str], resolve_dns: bool = True) -> dict[str, list[str]]:
    """
    Collect unique public IPs from:
      1. Email routing headers (Received, X-Originating-IP, X-Sender-IP, Received-SPF, Authentication-Results)
      2. Email body text
      3. Resolved hostnames of extracted URLs (when resolve_dns=True)
    Returns a dict mapping ip -> list of sources where it was found.
    """
    ip_sources: dict[str, list[str]] = {}

    def record_ip(ip: str, source: str):
        if ip not in ip_sources:
            ip_sources[ip] = []
        if source not in ip_sources[ip]:
            ip_sources[ip].append(source)

    header_names = (
        "Received",
        "X-Originating-IP",
        "X-Sender-IP",
        "Received-SPF",
        "Authentication-Results",
    )
    for hname in header_names:
        for hval in msg.get_all(hname, []):
            for ip in find_ips_in_text(str(hval)):
                record_ip(ip, f"Header ({hname})")

    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() in ("text/plain", "text/html"):
            for ip in find_ips_in_text(get_part_text(part)):
                record_ip(ip, "Email Body")

    resolved_hosts: set[str] = set()
    for url in urls:
        hostname = urlparse(url).hostname
        if not hostname or hostname in resolved_hosts:
            continue
        resolved_hosts.add(hostname)

        direct_ip = is_public_ip(hostname)
        if direct_ip:
            record_ip(direct_ip, f"URL Host ({hostname})")
            continue

        if resolve_dns:
            try:
                infos = socket.getaddrinfo(hostname, None)
                for info in infos:
                    sockaddr = info[4]
                    if sockaddr:
                        resolved_ip = is_public_ip(sockaddr[0])
                        if resolved_ip:
                            record_ip(resolved_ip, f"Resolved from {hostname}")
            except socket.gaierror:
                pass
            except Exception:
                pass

    return ip_sources


def extract_auth_results(msg: EmailMessage) -> dict[str, str]:
    """Extract SPF, DKIM, and DMARC authentication verdicts from email headers."""
    auth_blobs = [str(v) for v in msg.get_all("Authentication-Results", [])]
    auth_blobs.extend(str(v) for v in msg.get_all("ARC-Authentication-Results", []))
    spf_headers = [str(v) for v in msg.get_all("Received-SPF", [])]

    combined = "\n".join(auth_blobs)
    result = {"spf": "not_found", "dkim": "not_found", "dmarc": "not_found"}

    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{proto}\s*=\s*([a-zA-Z0-9_-]+)", combined, re.IGNORECASE)
        if m:
            result[proto] = m.group(1).lower()

    if result["spf"] == "not_found" and spf_headers:
        m = re.match(r"^\s*([a-zA-Z]+)", spf_headers[0])
        if m:
            result["spf"] = m.group(1).lower()

    return result


def extract_attachments(msg: EmailMessage) -> list[dict]:
    """
    Collect attachment metadata, SHA-256 hashes, and deep in-memory payload analysis
    (.zip/.tar inspection, Office VBA macros & remote templates, HTML smuggling, QR images).
    """
    attachments: list[dict] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = part.get_content_disposition()
        filename = part.get_filename()
        if disp == "attachment" or filename:
            raw_payload = part.get_payload(decode=True) or b""
            fname = filename or "unnamed_attachment"
            lower_name = fname.lower()
            ext = "." + lower_name.rsplit(".", 1)[-1] if "." in lower_name else ""
            sha256 = hashlib.sha256(raw_payload).hexdigest() if raw_payload else ""
            ctype = part.get_content_type()
            deep = inspect_attachment_payload(fname, ctype, raw_payload)

            attachments.append(
                {
                    "filename": fname,
                    "content_type": ctype,
                    "size_bytes": len(raw_payload),
                    "sha256": sha256,
                    "extension": ext,
                    "is_risky_ext": ext in RISKY_EXTENSIONS or deep["is_double_ext"],
                    "is_archive": ext in ARCHIVE_EXTENSIONS,
                    "deep_inspection": deep,
                }
            )
    return attachments


def extract_body_preview(msg: EmailMessage, max_chars: int = 4500) -> tuple[str, str]:
    """Return (clean plain-text preview, raw html string) of the email body."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    raw_html_blobs: list[str] = []

    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain_parts.append(get_part_text(part))
        elif ctype == "text/html":
            raw_html = get_part_text(part)
            raw_html_blobs.append(raw_html)
            parser = HrefParser()
            try:
                parser.feed(raw_html)
                html_parts.append(parser.get_readable_text())
            except Exception:
                pass

    text = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    if not text:
        text = "\n\n".join(p.strip() for p in html_parts if p.strip())

    if len(text) > max_chars:
        text = text[:max_chars] + "\n\n[... preview truncated ...]"
    return text, "\n".join(raw_html_blobs)


def inspect_email_structure(msg: EmailMessage, resolve_dns: bool = False) -> dict:
    """
    Build a comprehensive structured summary of headers, spoofing anomalies, lookalike domains,
    QR codes, NLP social-engineering signals, URLs, IPs, and deep attachment inspection.
    """
    subject = str(msg.get("Subject", "(No Subject)")).strip() or "(No Subject)"
    from_raw = str(msg.get("From", "")).strip()
    to_raw = ", ".join(str(v).strip() for v in msg.get_all("To", []))
    reply_to_raw = str(msg.get("Reply-To", "")).strip()
    return_path_raw = str(msg.get("Return-Path", "")).strip()
    date_raw = str(msg.get("Date", "")).strip()
    message_id = str(msg.get("Message-ID", "")).strip()

    from_name, from_addr = parseaddr(from_raw)
    _, reply_addr = parseaddr(reply_to_raw)
    _, return_addr = parseaddr(return_path_raw)

    from_domain = from_addr.split("@", 1)[1].lower() if "@" in from_addr else ""
    reply_domain = reply_addr.split("@", 1)[1].lower() if "@" in reply_addr else ""
    return_domain = return_addr.split("@", 1)[1].lower() if "@" in return_addr else ""

    auth = extract_auth_results(msg)
    attachments = extract_attachments(msg)
    qr_codes = extract_qr_codes_from_message(msg)
    body_preview, raw_html = extract_body_preview(msg)
    nlp_analysis = analyze_social_engineering_nlp(subject, body_preview, raw_html)

    # Collect extra URLs discovered inside QR codes or attachments (HTML smuggling / remote templates)
    extra_url_pairs: list[tuple[str, str, str]] = []
    for qr in qr_codes:
        if qr.get("url"):
            extra_url_pairs.append((qr["url"], "", f"QR Code ({qr['source']})"))

    for att in attachments:
        deep = att.get("deep_inspection") or {}
        for ext_u in deep.get("extracted_urls", []):
            extra_url_pairs.append((ext_u, "", f"Attachment ({att['filename']})"))

    urls, url_meta, deceptive_warnings = extract_url_details(msg, extra_pairs=extra_url_pairs)
    ip_sources = extract_ips(msg, urls, resolve_dns=resolve_dns)

    # Build Domain Intelligence inventory (Sender domain + Reply-To + URL hosts)
    domain_map: dict[str, dict] = {}

    def register_domain(host: str, role: str):
        host = (host or "").lower().strip(".")
        if not host or "." not in host or is_public_ip(host):
            return
        if host not in domain_map:
            lookalike = analyze_domain_lookalike(host)
            domain_map[host] = {
                "domain": host,
                "registrable_domain": get_registrable_domain(host),
                "roles": [role],
                "lookalike": lookalike,
                "rdap": None,
            }
        elif role not in domain_map[host]["roles"]:
            domain_map[host]["roles"].append(role)

    if from_domain:
        register_domain(from_domain, "Sender (From)")
    if reply_domain and reply_domain != from_domain:
        register_domain(reply_domain, "Reply-To")
    for u in urls:
        uhost = url_meta[u]["hostname"]
        if uhost:
            register_domain(uhost, "Embedded URL")

    domain_intel = list(domain_map.values())
    anomalies: list[str] = []

    # 1. Display name spoofing
    if from_name:
        embedded_emails = EMAIL_IN_TEXT_REGEX.findall(from_name)
        for emb in embedded_emails:
            if emb.lower() != from_addr.lower():
                anomalies.append(
                    f"Sender display name contains '{emb}' which differs from actual address '{from_addr}'"
                )

    # 2. Reply-To domain mismatch
    if (
        from_domain
        and reply_domain
        and _registrable_tail(from_domain) != _registrable_tail(reply_domain)
    ):
        anomalies.append(
            f"Reply-To address ({reply_addr}) uses a different domain than From ({from_addr})"
        )

    # 3. Authentication failures
    for proto in ("spf", "dkim", "dmarc"):
        val = auth.get(proto, "")
        if val in ("fail", "hardfail", "permerror"):
            anomalies.append(f"Email authentication failed: {proto.upper()}={val}")
        elif val == "softfail":
            anomalies.append(f"Email authentication warning: {proto.upper()}=softfail")

    # 4. Deceptive anchor text in HTML
    anomalies.extend(deceptive_warnings)

    # 5. Lookalike / Homograph domain warnings
    for d_item in domain_intel:
        lk = d_item["lookalike"]
        if lk.get("is_suspicious") and lk.get("summary"):
            if lk["summary"] not in anomalies:
                anomalies.append(lk["summary"])

    # 6. QR Code ("Quishing") warnings
    for qr in qr_codes:
        anomalies.append(
            f"QR Code ('Quishing' vector) detected in {qr['source']} decoding to: {qr['payload']}"
        )

    # 7. Deep attachment findings & risky extensions
    for att in attachments:
        deep = att.get("deep_inspection") or {}
        for f_msg in deep.get("findings", []):
            if f_msg not in anomalies:
                anomalies.append(f_msg)
        if att["is_risky_ext"] and not deep.get("findings"):
            anomalies.append(
                f"High-risk attachment type detected: '{att['filename']}' ({att['extension']})"
            )

    # 8. NLP Social-Engineering & Obfuscation warnings
    if nlp_analysis["level"] in ("high", "moderate"):
        tactic_str = ", ".join(nlp_analysis["tactics"])
        anomalies.append(
            f"Social-engineering language detected ({nlp_analysis['level'].upper()} — {tactic_str})"
        )
    for obf in nlp_analysis.get("obfuscation_flags", []):
        if obf not in anomalies:
            anomalies.append(obf)

    interesting_headers = []
    for key in (
        "From",
        "Reply-To",
        "Return-Path",
        "To",
        "Subject",
        "Date",
        "Message-ID",
        "Authentication-Results",
        "Received-SPF",
        "X-Originating-IP",
        "X-Sender-IP",
        "Received",
    ):
        for val in msg.get_all(key, []):
            interesting_headers.append({"name": key, "value": str(val).strip()})

    recipient_list = [addr for _, addr in getaddresses(msg.get_all("To", [])) if addr]

    return {
        "subject": subject,
        "from_raw": from_raw,
        "from_name": from_name,
        "from_email": from_addr,
        "from_domain": from_domain,
        "reply_to": reply_to_raw,
        "reply_to_email": reply_addr,
        "return_path": return_addr,
        "return_domain": return_domain,
        "to": ", ".join(recipient_list) or to_raw,
        "date": date_raw,
        "message_id": message_id,
        "auth": auth,
        "anomalies": anomalies,
        "qr_codes": qr_codes,
        "domain_intel": domain_intel,
        "nlp_analysis": nlp_analysis,
        "urls": urls,
        "url_meta": url_meta,
        "ip_sources": ip_sources,
        "attachments": attachments,
        "body_preview": body_preview,
        "headers": interesting_headers,
    }
