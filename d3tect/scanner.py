"""Asynchronous ScanManager, SSE EventBus, and composite phishing risk scoring."""

import queue
import socket
import threading
import uuid
from datetime import datetime
from urllib.parse import urlparse

from .config import get_api_keys
from .heuristics import (
    analyze_domain_lookalike,
    generate_executive_summary,
    get_registrable_domain,
)
from .intel import (
    check_hash_virustotal,
    lookup_domain_rdap,
    scan_ip_abuseipdb,
    scan_url_urlscan,
    scan_url_virustotal,
    unroll_url_redirects,
)
from .parser import (
    extract_ips,
    inspect_email_structure,
    is_public_ip,
    normalize_url,
    parse_eml_bytes,
)
from .storage import Storage


class EventBus:
    """Thread-safe Server-Sent Events (SSE) broadcaster for live UI updates."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue] = set()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=250)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event_type: str, data: dict) -> None:
        msg = {"event": event_type, "data": data}
        with self._lock:
            dead = []
            for q in self._subscribers:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.discard(q)


def compute_risk_assessment(report: dict) -> tuple[str, int, list[str]]:
    """
    Combine URL, IP, domain lookalike/RDAP, redirect, QR code, NLP social-engineering,
    attachment payload, and header/authentication findings into:
      (verdict: 'clean' | 'suspicious' | 'malicious', risk_score: 0..100, reasons: list[str])
    """
    score = 0
    reasons: list[str] = []

    def add_reason(msg: str):
        if msg and msg not in reasons:
            reasons.append(msg)

    # 1. Header, Authentication, Lookalike, QR, NLP & Deep Attachment anomalies
    for anomaly in report.get("anomalies", []):
        add_reason(anomaly)
        lower = anomaly.lower()
        if any(
            k in lower
            for k in (
                "homograph",
                "typosquatted",
                "lookalike",
                "combo-squatted",
                "deceptive subdomain",
                "remote template",
                "vba/xlm macros",
                "macro execution",
                "double-extension",
                "double file extension",
                "right-to-left override",
                "credential harvesting form",
                "html smuggling",
            )
        ):
            score += 50
        elif "deceptive link" in lower or "high-risk attachment" in lower or "executable/script payload" in lower:
            score += 42
        elif "password-protected/encrypted" in lower:
            score += 30
        elif "qr code ('quishing'" in lower:
            score += 25
        elif "authentication failed" in lower or "sender display name" in lower or "reply-to" in lower:
            score += 25
        elif "social-engineering language" in lower:
            score += 20 if "high" in lower else 12
        else:
            score += 15

    # 2. Domain Intelligence (Lookalike + RDAP Domain Age)
    for d_item in report.get("domain_intel", []):
        dom = d_item.get("domain", "")
        lk = d_item.get("lookalike") or {}
        if lk.get("is_suspicious") and lk.get("summary"):
            if lk["summary"] not in reasons:
                add_reason(lk["summary"])
                score += 45 if lk.get("severity") == "high" else 25

        rdap = d_item.get("rdap") or {}
        age = rdap.get("age_days")
        if age is not None:
            if age <= 14:
                score += 50
                add_reason(
                    f"RDAP: Newly Registered Domain '{rdap.get('domain', dom)}' created {age} day(s) ago ({rdap.get('registered_at')})"
                )
            elif age <= 30:
                score += 35
                add_reason(
                    f"RDAP: Newly Registered Domain '{rdap.get('domain', dom)}' created {age} days ago ({rdap.get('registered_at')})"
                )
            elif age <= 90:
                score += 15
                add_reason(
                    f"RDAP: Recently registered domain '{rdap.get('domain', dom)}' ({age} days old)"
                )

    # 3. URL findings (Redirect chains + VirusTotal + urlscan.io)
    for u_item in report.get("url_results", []):
        url = u_item.get("url", "")
        redir = u_item.get("redirects") or {}
        vt = u_item.get("virustotal") or {}
        us = u_item.get("urlscan") or {}

        if redir.get("open_redirect_param"):
            score += 20
            add_reason(
                f"URL Redirect: '{url[:65]}' embeds open-redirect destination '{redir['open_redirect_param'][:65]}'"
            )
        elif redir.get("is_shortener") and redir.get("hop_count", 0) > 0:
            score += 15
            add_reason(
                f"URL Shortener '{url}' unrolls to '{redir.get('final_url')}'"
            )
        elif redir.get("cross_domain") and redir.get("hop_count", 0) >= 2:
            score += 15
            add_reason(
                f"Multi-hop cross-domain redirect ({redir['hop_count']} hops): {url[:50]} -> {redir.get('final_url', '')[:60]}"
            )

        vt_mal = int(vt.get("malicious", 0) or 0)
        vt_susp = int(vt.get("suspicious", 0) or 0)
        if vt_mal > 0:
            score += 65 + min(30, vt_mal * 5)
            add_reason(f"VirusTotal: {vt_mal} security engine(s) flagged URL {url}")
        elif vt_susp > 0:
            score += 35
            add_reason(f"VirusTotal: {vt_susp} engine(s) marked URL suspicious ({url})")

        us_mal = bool(us.get("malicious", False))
        us_score = int(us.get("score", 0) or 0)
        if us_mal or us_score >= 50:
            score += 75
            add_reason(f"urlscan.io: Flagged {url} as high-risk/malicious (score {us_score}/100)")
        elif us_score > 0:
            score += 35
            add_reason(f"urlscan.io: Non-zero risk score ({us_score}/100) for {url}")

    # 4. Attachment hashes (Outer + Inner Archive files on VirusTotal)
    for att in report.get("attachments", []):
        vt = att.get("virustotal") or {}
        att_mal = int(vt.get("malicious", 0) or 0)
        att_susp = int(vt.get("suspicious", 0) or 0)
        if att_mal > 0:
            score += 80 + min(20, att_mal * 4)
            add_reason(
                f"VirusTotal: Attachment '{att.get('filename')}' flagged by {att_mal} AV engine(s)"
            )
        elif att_susp > 0:
            score += 35
            add_reason(
                f"VirusTotal: Attachment '{att.get('filename')}' marked suspicious by {att_susp} engine(s)"
            )

        deep = att.get("deep_inspection") or {}
        for inner in deep.get("archive_files", []):
            ivt = inner.get("virustotal") or {}
            imal = int(ivt.get("malicious", 0) or 0)
            if imal > 0:
                score += 85
                add_reason(
                    f"VirusTotal: Inner archive file '{inner.get('filename')}' inside '{att.get('filename')}' flagged by {imal} engine(s)"
                )

    # 5. IP Reputation (AbuseIPDB)
    for ip_item in report.get("ip_results", []):
        ip = ip_item.get("ip", "")
        ab = ip_item.get("abuseipdb") or {}
        if ab.get("status") != "ok":
            continue
        ab_score = int(ab.get("abuse_score", 0) or 0)
        is_tor = bool(ab.get("is_tor", False))
        reports_cnt = int(ab.get("total_reports", 0) or 0)

        if ab_score >= 50 or is_tor:
            score += 70
            tor_note = " [Tor Exit Node]" if is_tor else ""
            add_reason(
                f"AbuseIPDB: High abuse confidence ({ab_score}%){tor_note} for IP {ip}"
            )
        elif ab_score >= 20:
            score += 30
            add_reason(
                f"AbuseIPDB: Elevated abuse score ({ab_score}%, {reports_cnt} reports) for IP {ip}"
            )
        elif ab_score > 0 or (reports_cnt > 0 and not ab.get("is_whitelisted")):
            score += 10
            add_reason(
                f"AbuseIPDB: Prior abuse reports on record ({ab_score}%, {reports_cnt} reports) for IP {ip}"
            )

    final_score = min(100, score)
    if final_score >= 70:
        verdict = "malicious"
    elif final_score >= 25:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return verdict, final_score, reasons


class ScanManager:
    """Coordinates background threat-intelligence scanning for uploaded and live IMAP emails."""

    def __init__(self, storage: Storage, event_bus: EventBus):
        self.storage = storage
        self.events = event_bus
        self._queue: queue.Queue[tuple[str, bool]] = queue.Queue()
        self._worker = threading.Thread(
            target=self._worker_loop, name="D3tect-ScanWorker", daemon=True
        )
        self._worker.start()

    def _ts(self) -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _build_initial_url_items(self, urls: list[str], url_meta: dict) -> list[dict]:
        return [
            {
                "url": u,
                "hostname": url_meta[u]["hostname"],
                "registrable_domain": url_meta[u].get("registrable_domain", ""),
                "anchors": url_meta[u]["anchors"],
                "sources": url_meta[u]["sources"],
                "deceptive": url_meta[u]["deceptive"],
                "lookalike": url_meta[u].get("lookalike", {}),
                "redirects": None,
                "virustotal": None,
                "urlscan": None,
            }
            for u in urls
        ]

    def enqueue_email_bytes(
        self,
        raw_bytes: bytes,
        source: str = "eml_upload",
        source_ref: str = "email.eml",
        force_refresh: bool = False,
    ) -> dict:
        """Parse an email immediately, store initial scan record, and queue API checks."""
        msg = parse_eml_bytes(raw_bytes)
        parsed = inspect_email_structure(msg, resolve_dns=False)

        scan_id = uuid.uuid4().hex[:12]
        initial_logs = [
            f"[{self._ts()}] Parsed email '{parsed['subject']}' from {parsed['from_raw'] or 'Unknown sender'}.",
            f"[{self._ts()}] Harvested {len(parsed['urls'])} URL(s), {len(parsed['qr_codes'])} QR code(s), {len(parsed['domain_intel'])} domain(s), and {len(parsed['attachments'])} attachment(s).",
        ]

        report = {
            "kind": "email",
            "meta": {
                "subject": parsed["subject"],
                "from_raw": parsed["from_raw"],
                "from_name": parsed["from_name"],
                "from_email": parsed["from_email"],
                "from_domain": parsed["from_domain"],
                "reply_to": parsed["reply_to"],
                "return_path": parsed["return_path"],
                "to": parsed["to"],
                "date": parsed["date"],
                "message_id": parsed["message_id"],
            },
            "auth": parsed["auth"],
            "anomalies": parsed["anomalies"],
            "qr_codes": parsed["qr_codes"],
            "domain_intel": parsed["domain_intel"],
            "nlp_analysis": parsed["nlp_analysis"],
            "executive_summary": "",
            "headers": parsed["headers"],
            "body_preview": parsed["body_preview"],
            "url_results": self._build_initial_url_items(parsed["urls"], parsed["url_meta"]),
            "ip_results": [
                {"ip": ip, "sources": srcs, "abuseipdb": None}
                for ip, srcs in parsed["ip_sources"].items()
            ],
            "attachments": [
                {**att, "virustotal": None} for att in parsed["attachments"]
            ],
            "risk_reasons": list(parsed["anomalies"]),
            "logs": initial_logs,
        }

        init_verdict, init_score, _ = compute_risk_assessment(report)
        report["executive_summary"] = generate_executive_summary(report, init_verdict, init_score)

        created = self.storage.create_scan(
            {
                "id": scan_id,
                "source": source,
                "source_ref": source_ref,
                "subject": parsed["subject"],
                "sender": parsed["from_raw"] or parsed["from_email"] or "Unknown",
                "recipient": parsed["to"],
                "email_date": parsed["date"],
                "status": "queued",
                "progress_pct": 5,
                "progress_msg": "Queued for threat intelligence & RDAP inspection...",
                "verdict": "pending",
                "risk_score": init_score,
                "url_count": len(parsed["urls"]),
                "ip_count": len(parsed["ip_sources"]),
                "attachment_count": len(parsed["attachments"]),
                "report": report,
            },
            raw_eml=raw_bytes,
        )

        self.events.publish("scan_created", created)
        self._queue.put((scan_id, force_refresh))
        return created

    def enqueue_quick_ioc(self, raw_target: str, force_refresh: bool = True) -> dict:
        """Scan a standalone URL or public IP directly from the Quick IOC bar."""
        target = raw_target.strip()
        scan_id = uuid.uuid4().hex[:12]

        public_ip = is_public_ip(target)
        urls: list[str] = []
        ip_sources: dict[str, list[str]] = {}
        domain_intel: list[dict] = []

        if public_ip:
            ip_sources[public_ip] = ["Direct IP Lookup"]
            subject = f"IP Lookup: {public_ip}"
        else:
            norm_url = normalize_url(target)
            if not norm_url.lower().startswith(("http://", "https://")):
                norm_url = "http://" + norm_url
            urls.append(norm_url)
            uhost = (urlparse(norm_url).hostname or "").lower()
            if uhost and not is_public_ip(uhost):
                domain_intel.append(
                    {
                        "domain": uhost,
                        "registrable_domain": get_registrable_domain(uhost),
                        "roles": ["Direct URL Lookup"],
                        "lookalike": analyze_domain_lookalike(uhost),
                        "rdap": None,
                    }
                )
            subject = f"URL Lookup: {norm_url}"

        report = {
            "kind": "quick_ioc",
            "target": target,
            "meta": {
                "subject": subject,
                "from_raw": "Manual IOC Lookup",
                "from_name": "",
                "from_email": "",
                "from_domain": "",
                "reply_to": "",
                "return_path": "",
                "to": "",
                "date": "",
                "message_id": "",
            },
            "auth": {"spf": "n/a", "dkim": "n/a", "dmarc": "n/a"},
            "anomalies": [],
            "qr_codes": [],
            "domain_intel": domain_intel,
            "nlp_analysis": {"score": 0, "level": "low", "tactics": [], "matches": [], "obfuscation_flags": []},
            "executive_summary": "",
            "headers": [],
            "body_preview": "",
            "url_results": [
                {
                    "url": u,
                    "hostname": (urlparse(u).hostname or "").lower(),
                    "registrable_domain": get_registrable_domain((urlparse(u).hostname or "").lower()),
                    "anchors": [],
                    "sources": ["Manual Input"],
                    "deceptive": False,
                    "lookalike": analyze_domain_lookalike((urlparse(u).hostname or "").lower()),
                    "redirects": None,
                    "virustotal": None,
                    "urlscan": None,
                }
                for u in urls
            ],
            "ip_results": [
                {"ip": ip, "sources": srcs, "abuseipdb": None}
                for ip, srcs in ip_sources.items()
            ],
            "attachments": [],
            "risk_reasons": [],
            "logs": [f"[{self._ts()}] Queued direct IOC inspection for '{target}'."],
        }

        created = self.storage.create_scan(
            {
                "id": scan_id,
                "source": "quick_ioc",
                "source_ref": target,
                "subject": subject,
                "sender": "Direct IOC Lookup",
                "recipient": "",
                "email_date": "",
                "status": "queued",
                "progress_pct": 5,
                "progress_msg": "Queued for IOC analysis...",
                "verdict": "pending",
                "risk_score": 0,
                "url_count": len(urls),
                "ip_count": len(ip_sources),
                "attachment_count": 0,
                "report": report,
            },
            raw_eml=None,
        )
        self.events.publish("scan_created", created)
        self._queue.put((scan_id, force_refresh))
        return created

    def rescan(self, scan_id: str) -> dict | None:
        """Re-run threat intelligence checks for an existing scan (bypassing indicator cache)."""
        existing = self.storage.get_scan(scan_id, include_report=True)
        if not existing:
            return None

        raw_eml = self.storage.get_raw_eml(scan_id)
        report = existing.get("report", {})

        if raw_eml:
            msg = parse_eml_bytes(raw_eml)
            parsed = inspect_email_structure(msg, resolve_dns=False)
            report["anomalies"] = parsed["anomalies"]
            report["auth"] = parsed["auth"]
            report["qr_codes"] = parsed["qr_codes"]
            report["domain_intel"] = parsed["domain_intel"]
            report["nlp_analysis"] = parsed["nlp_analysis"]
            report["url_results"] = self._build_initial_url_items(parsed["urls"], parsed["url_meta"])
            report["ip_results"] = [
                {"ip": ip, "sources": srcs, "abuseipdb": None}
                for ip, srcs in parsed["ip_sources"].items()
            ]
            report["attachments"] = [{**att, "virustotal": None} for att in parsed["attachments"]]
        else:
            for u_item in report.get("url_results", []):
                u_item["redirects"] = None
                u_item["virustotal"] = None
                u_item["urlscan"] = None
            for d_item in report.get("domain_intel", []):
                d_item["rdap"] = None
            for ip_item in report.get("ip_results", []):
                ip_item["abuseipdb"] = None

        report.setdefault("logs", []).append(
            f"[{self._ts()}] Manual fresh re-scan requested (bypassing indicator cache)."
        )

        updated = self.storage.update_scan(
            scan_id,
            status="queued",
            progress_pct=5,
            progress_msg="Queued for fresh re-scan...",
            verdict="pending",
            report=report,
        )
        full = self.storage.get_scan(scan_id, include_report=True)
        self.events.publish("scan_updated", full or updated)
        self._queue.put((scan_id, True))
        return full

    def _worker_loop(self) -> None:
        while True:
            scan_id, force_refresh = self._queue.get()
            try:
                self._execute_scan(scan_id, force_refresh=force_refresh)
            except Exception as exc:
                existing = self.storage.get_scan(scan_id, include_report=True)
                if existing:
                    rep = existing.get("report", {})
                    rep.setdefault("logs", []).append(f"[{self._ts()}] Fatal scan error: {exc}")
                    self.storage.update_scan(
                        scan_id,
                        status="error",
                        progress_msg=f"Error: {exc}",
                        report=rep,
                    )
                    self.events.publish(
                        "scan_updated", self.storage.get_scan(scan_id, include_report=True)
                    )
            finally:
                self._queue.task_done()

    def _execute_scan(self, scan_id: str, force_refresh: bool = False) -> None:
        scan = self.storage.get_scan(scan_id, include_report=True)
        if not scan:
            return

        report = scan["report"]
        logs: list[str] = report.setdefault("logs", [])

        def log_and_emit(msg: str, pct: int | None = None, push_full: bool = False):
            logs.append(f"[{self._ts()}] {msg}")
            fields: dict = {"progress_msg": msg, "report": report}
            if pct is not None:
                fields["progress_pct"] = max(5, min(99, int(pct)))
            summary = self.storage.update_scan(scan_id, **fields)
            if push_full:
                self.events.publish(
                    "scan_updated", self.storage.get_scan(scan_id, include_report=True)
                )
            else:
                self.events.publish("scan_progress", summary)

        def progress_note(text: str):
            self.storage.update_scan(scan_id, progress_msg=text)
            self.events.publish(
                "scan_progress", self.storage.get_scan(scan_id, include_report=False)
            )

        self.storage.update_scan(
            scan_id,
            status="scanning",
            progress_pct=8,
            progress_msg="Unrolling redirects & resolving domains...",
        )
        self.events.publish("scan_progress", self.storage.get_scan(scan_id, include_report=False))

        url_items = report.get("url_results", [])
        domain_intel = report.setdefault("domain_intel", [])
        existing_domains = {d["domain"]: d for d in domain_intel}

        # Step 1: Unroll URL Redirect Chains & discover final landing domains
        for u_item in url_items:
            target_url = u_item["url"]
            redir = unroll_url_redirects(target_url, on_progress=progress_note)
            u_item["redirects"] = redir
            final_host = redir.get("final_hostname", "")
            if redir.get("hop_count", 0) > 0:
                log_and_emit(
                    f"Redirect chain ({redir['hop_count']} hop(s)): {target_url} -> {redir['final_url']}",
                    pct=10,
                    push_full=True,
                )
            if final_host and "." in final_host and not is_public_ip(final_host):
                if final_host not in existing_domains:
                    lk = analyze_domain_lookalike(final_host)
                    new_dom = {
                        "domain": final_host,
                        "registrable_domain": get_registrable_domain(final_host),
                        "roles": ["Redirect Destination"],
                        "lookalike": lk,
                        "rdap": None,
                    }
                    domain_intel.append(new_dom)
                    existing_domains[final_host] = new_dom
                    if lk.get("is_suspicious") and lk.get("summary"):
                        report.setdefault("anomalies", []).append(lk["summary"])

        # Step 2: Free RDAP Domain Age Lookup (24h cache)
        rdap_by_reg: dict[str, dict] = {}
        for d_item in domain_intel:
            reg_dom = d_item.get("registrable_domain") or get_registrable_domain(d_item["domain"])
            if not reg_dom:
                continue
            if reg_dom in rdap_by_reg:
                d_item["rdap"] = rdap_by_reg[reg_dom]
                continue

            cached_rdap = (
                None
                if force_refresh
                else self.storage.get_cached_indicator("rdap", reg_dom, ttl_seconds=86400)
            )
            if cached_rdap:
                d_item["rdap"] = cached_rdap
                rdap_by_reg[reg_dom] = cached_rdap
            else:
                rdap_res = lookup_domain_rdap(reg_dom, on_progress=progress_note)
                d_item["rdap"] = rdap_res
                rdap_by_reg[reg_dom] = rdap_res
                self.storage.set_cached_indicator("rdap", reg_dom, rdap_res)

            age = (d_item["rdap"] or {}).get("age_days")
            if age is not None:
                log_and_emit(
                    f"[RDAP] Domain '{reg_dom}' registered {d_item['rdap'].get('registered_at')} ({age} days old, Registrar: {d_item['rdap'].get('registrar')})",
                    pct=14,
                    push_full=True,
                )

        # Step 3: Resolve DNS for URLs (including unrolled final URLs) to populate full IP list
        raw_eml = self.storage.get_raw_eml(scan_id)
        all_urls_for_dns = []
        for u_item in url_items:
            all_urls_for_dns.append(u_item["url"])
            final_u = (u_item.get("redirects") or {}).get("final_url")
            if final_u and final_u not in all_urls_for_dns:
                all_urls_for_dns.append(final_u)

        if raw_eml:
            msg = parse_eml_bytes(raw_eml)
            ip_map = extract_ips(msg, all_urls_for_dns, resolve_dns=True)
        else:
            ip_map = {item["ip"]: list(item["sources"]) for item in report.get("ip_results", [])}
            for u in all_urls_for_dns:
                host = urlparse(u).hostname
                if not host:
                    continue
                direct = is_public_ip(host)
                if direct:
                    ip_map.setdefault(direct, []).append(f"URL Host ({host})")
                else:
                    try:
                        for info in socket.getaddrinfo(host, None):
                            if info[4]:
                                rip = is_public_ip(info[4][0])
                                if rip and f"Resolved from {host}" not in ip_map.setdefault(rip, []):
                                    ip_map[rip].append(f"Resolved from {host}")
                    except Exception:
                        pass

        report["ip_results"] = [
            {"ip": ip, "sources": srcs, "abuseipdb": None}
            for ip, srcs in ip_map.items()
        ]
        self.storage.update_scan(scan_id, ip_count=len(ip_map), url_count=len(url_items), report=report)
        log_and_emit(
            f"Indicator inventory ready: {len(url_items)} URL(s), {len(domain_intel)} domain(s), {len(ip_map)} public IP(s), {len(report.get('attachments', []))} attachment(s).",
            pct=18,
            push_full=True,
        )

        keys = get_api_keys()
        vt_key = keys.get("virustotal", "")
        us_key = keys.get("urlscan", "")
        ab_key = keys.get("abuseipdb", "")

        missing = [
            name
            for name, val in (("VirusTotal", vt_key), ("urlscan.io", us_key), ("AbuseIPDB", ab_key))
            if not val
        ]
        if missing:
            log_and_emit(f"Note: Unconfigured service(s) will be skipped: {', '.join(missing)}.")

        att_items = [a for a in report.get("attachments", []) if a.get("sha256")]
        ip_items = report.get("ip_results", [])

        total_steps = (
            len(url_items) * ((1 if vt_key else 0) + (1 if us_key else 0))
            + (len(att_items) if vt_key else 0)
            + (len(ip_items) if ab_key else 0)
        )
        completed_steps = 0

        def next_pct() -> int:
            if total_steps <= 0:
                return 95
            return 18 + int((completed_steps / total_steps) * 79)

        # Step 4: URL inspection (VirusTotal + urlscan.io)
        for idx, u_item in enumerate(url_items, start=1):
            # If URL was a shortener/redirect, scan the unrolled destination URL as well/instead
            redir = u_item.get("redirects") or {}
            scan_target = (
                redir["final_url"]
                if (redir.get("hop_count", 0) > 0 and redir.get("final_url"))
                else u_item["url"]
            )

            if vt_key:
                cached = None if force_refresh else self.storage.get_cached_indicator("vt_url", scan_target)
                if cached:
                    u_item["virustotal"] = cached
                    completed_steps += 1
                    log_and_emit(
                        f"[URL {idx}/{len(url_items)}] VirusTotal (cached): {cached.get('malicious', 0)} malicious / {cached.get('suspicious', 0)} suspicious for {scan_target}",
                        pct=next_pct(),
                        push_full=True,
                    )
                else:
                    vt_res = scan_url_virustotal(
                        scan_target, vt_key, force_rescan=force_refresh, on_progress=progress_note
                    )
                    u_item["virustotal"] = vt_res
                    self.storage.set_cached_indicator("vt_url", scan_target, vt_res)
                    completed_steps += 1
                    if vt_res.get("status") == "ok":
                        log_and_emit(
                            f"[URL {idx}/{len(url_items)}] VirusTotal: {vt_res['malicious']} malicious, {vt_res['suspicious']} suspicious, {vt_res['harmless']} harmless ({scan_target})",
                            pct=next_pct(),
                            push_full=True,
                        )
                    else:
                        log_and_emit(
                            f"[URL {idx}/{len(url_items)}] VirusTotal warning: {vt_res.get('error', 'unfinished')}",
                            pct=next_pct(),
                            push_full=True,
                        )

            if us_key:
                cached = None if force_refresh else self.storage.get_cached_indicator("urlscan", scan_target)
                if cached:
                    u_item["urlscan"] = cached
                    completed_steps += 1
                    log_and_emit(
                        f"[URL {idx}/{len(url_items)}] urlscan.io (cached): Risk {cached.get('score', 0)}/100 for {scan_target}",
                        pct=next_pct(),
                        push_full=True,
                    )
                else:
                    us_res = scan_url_urlscan(scan_target, us_key, on_progress=progress_note)
                    u_item["urlscan"] = us_res
                    self.storage.set_cached_indicator("urlscan", scan_target, us_res)
                    completed_steps += 1
                    if us_res.get("status") == "ok":
                        log_and_emit(
                            f"[URL {idx}/{len(url_items)}] urlscan.io: Risk {us_res['score']}/100, malicious={us_res['malicious']} ({scan_target})",
                            pct=next_pct(),
                            push_full=True,
                        )
                    elif us_res.get("status") == "skipped_by_api":
                        log_and_emit(
                            f"[URL {idx}/{len(url_items)}] {us_res.get('note')}",
                            pct=next_pct(),
                            push_full=True,
                        )
                    else:
                        log_and_emit(
                            f"[URL {idx}/{len(url_items)}] urlscan.io note: {us_res.get('error', 'unfinished')}",
                            pct=next_pct(),
                            push_full=True,
                        )

        # Step 5: Attachment outer & inner archive hash checks (VirusTotal)
        if vt_key and att_items:
            for att in report.get("attachments", []):
                sha = att.get("sha256")
                if not sha:
                    continue
                cached = None if force_refresh else self.storage.get_cached_indicator("vt_hash", sha)
                if cached:
                    att["virustotal"] = cached
                else:
                    vt_hash_res = check_hash_virustotal(sha, vt_key, on_progress=progress_note)
                    att["virustotal"] = vt_hash_res
                    self.storage.set_cached_indicator("vt_hash", sha, vt_hash_res)

                # Also check risky inner archive file hashes (up to 3 per archive)
                deep = att.get("deep_inspection") or {}
                inner_checked = 0
                for inner in deep.get("archive_files", []):
                    inner_sha = inner.get("sha256")
                    if not inner_sha or inner_checked >= 3:
                        continue
                    if inner.get("is_risky_ext") or inner.get("is_double_ext") or len(deep.get("archive_files", [])) <= 3:
                        inner_cached = (
                            None
                            if force_refresh
                            else self.storage.get_cached_indicator("vt_hash", inner_sha)
                        )
                        if inner_cached:
                            inner["virustotal"] = inner_cached
                        else:
                            inner_vt = check_hash_virustotal(inner_sha, vt_key, on_progress=progress_note)
                            inner["virustotal"] = inner_vt
                            self.storage.set_cached_indicator("vt_hash", inner_sha, inner_vt)
                        inner_checked += 1

                completed_steps += 1
                res_obj = att["virustotal"]
                if res_obj.get("status") == "ok":
                    log_and_emit(
                        f"[Attachment] VirusTotal hash check for '{att['filename']}': {res_obj['malicious']} malicious",
                        pct=next_pct(),
                        push_full=True,
                    )
                else:
                    log_and_emit(
                        f"[Attachment] '{att['filename']}' SHA-256 checked ({res_obj.get('note') or res_obj.get('error', 'done')})",
                        pct=next_pct(),
                        push_full=True,
                    )

        # Step 6: IP Reputation checks (AbuseIPDB)
        if ab_key and ip_items:
            for idx, ip_item in enumerate(ip_items, start=1):
                ip_addr = ip_item["ip"]
                cached = None if force_refresh else self.storage.get_cached_indicator("abuseipdb", ip_addr)
                if cached:
                    ip_item["abuseipdb"] = cached
                    completed_steps += 1
                    log_and_emit(
                        f"[IP {idx}/{len(ip_items)}] AbuseIPDB (cached): {ip_addr} -> {cached.get('abuse_score', 0)}% confidence",
                        pct=next_pct(),
                        push_full=True,
                    )
                else:
                    ab_res = scan_ip_abuseipdb(ip_addr, ab_key, on_progress=progress_note)
                    ip_item["abuseipdb"] = ab_res
                    self.storage.set_cached_indicator("abuseipdb", ip_addr, ab_res)
                    completed_steps += 1
                    if ab_res.get("status") == "ok":
                        log_and_emit(
                            f"[IP {idx}/{len(ip_items)}] AbuseIPDB: {ip_addr} -> {ab_res['abuse_score']}% abuse confidence ({ab_res['total_reports']} reports, {ab_res['isp']})",
                            pct=next_pct(),
                            push_full=True,
                        )
                    else:
                        log_and_emit(
                            f"[IP {idx}/{len(ip_items)}] AbuseIPDB warning for {ip_addr}: {ab_res.get('error')}",
                            pct=next_pct(),
                            push_full=True,
                        )

        # Step 7: Finalize verdict, risk score & executive summary
        verdict, risk_score, reasons = compute_risk_assessment(report)
        report["risk_reasons"] = reasons
        report["executive_summary"] = generate_executive_summary(report, verdict, risk_score)
        logs.append(
            f"[{self._ts()}] Inspection completed -> Verdict: {verdict.upper()} (Risk Score: {risk_score}/100)."
        )

        self.storage.update_scan(
            scan_id,
            status="completed",
            progress_pct=100,
            progress_msg=f"Completed — {verdict.upper()} ({risk_score}/100)",
            verdict=verdict,
            risk_score=risk_score,
            report=report,
        )
        final_scan = self.storage.get_scan(scan_id, include_report=True)
        self.events.publish("scan_completed", final_scan)
