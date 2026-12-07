"""Threat Intelligence API integrations: VirusTotal v3, urlscan.io v1, AbuseIPDB v2, RDAP, and Redirect Unrolling."""

import base64
import re
import threading
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import parse_qs, unquote, urljoin, urlparse

import requests

VT_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
VT_FILE_ENDPOINT = "https://www.virustotal.com/api/v3/files/{sha256}"
ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
URLSCAN_SCAN_ENDPOINT = "https://urlscan.io/api/v1/scan/"
URLSCAN_RESULT_ENDPOINT = "https://urlscan.io/api/v1/result/{uuid}/"

REQUEST_TIMEOUT = 30            # seconds before a request gives up
MIN_SECONDS_BETWEEN_CALLS = 15  # free VT API = 4 requests/minute
MAX_POLLS = 8                   # how many times to wait for a report to finish
URLSCAN_POLL_INTERVAL = 10      # seconds between urlscan.io result polls

_vt_lock = threading.Lock()
_last_vt_call = 0.0

ProgressCallback = Callable[[str], None] | None


def _emit(cb: ProgressCallback, msg: str) -> None:
    if cb:
        try:
            cb(msg)
        except Exception:
            pass


def vt_url_id(target_url: str) -> str:
    """Compute VirusTotal v3 URL identifier (unpadded URL-safe base64)."""
    return base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").rstrip("=")


def throttle_vt(on_progress: ProgressCallback = None) -> None:
    """Keep VirusTotal calls under the free-tier rate limit (4 requests/minute)."""
    global _last_vt_call
    with _vt_lock:
        wait = MIN_SECONDS_BETWEEN_CALLS - (time.monotonic() - _last_vt_call)
        if wait > 0:
            _emit(on_progress, f"Waiting {wait:.0f}s for VirusTotal rate limit (4 req/min)...")
            time.sleep(wait)
        _last_vt_call = time.monotonic()


def vt_request(
    method: str,
    url: str,
    api_key: str,
    on_progress: ProgressCallback = None,
    allow_404: bool = False,
    **kwargs,
) -> dict | None:
    headers = {"accept": "application/json", "x-apikey": api_key}
    for attempt in range(2):
        throttle_vt(on_progress=on_progress)
        response = requests.request(
            method, url, headers=headers, timeout=REQUEST_TIMEOUT, **kwargs
        )
        if allow_404 and response.status_code == 404:
            return None
        if response.status_code == 429 and attempt == 0:
            _emit(on_progress, "VirusTotal rate limit hit (HTTP 429) — resting for 60s...")
            time.sleep(60)
            continue
        response.raise_for_status()
        return response.json()
    return None


def _verdict_from_vt_stats(stats: dict) -> str:
    if stats.get("malicious", 0) > 0:
        return "malicious"
    if stats.get("suspicious", 0) > 0:
        return "suspicious"
    return "clean"


def scan_url_virustotal(
    target_url: str,
    api_key: str,
    force_rescan: bool = False,
    on_progress: ProgressCallback = None,
) -> dict:
    """
    Check a URL on VirusTotal v3.
    Checks existing VT URL report first (1 API call) unless force_rescan=True,
    falling back to submitting a fresh scan + polling until completed.
    """
    url_id = vt_url_id(target_url)
    permalink = f"https://www.virustotal.com/gui/url/{url_id}"

    try:
        if not force_rescan:
            _emit(on_progress, f"Querying VirusTotal cache for {target_url[:65]}...")
            existing = vt_request(
                "GET",
                f"{VT_URL_ENDPOINT}/{url_id}",
                api_key,
                on_progress=on_progress,
                allow_404=True,
            )
            if existing and "data" in existing:
                attrs = existing["data"].get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                total_engines = sum(int(v) for v in stats.values() if isinstance(v, int))
                if total_engines > 0:
                    return {
                        "status": "ok",
                        "source_mode": "existing_report",
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "reputation": attrs.get("reputation", 0),
                        "verdict": _verdict_from_vt_stats(stats),
                        "permalink": permalink,
                    }

        _emit(on_progress, f"Submitting {target_url[:65]} to VirusTotal for fresh scan...")
        submit_res = vt_request(
            "POST", VT_URL_ENDPOINT, api_key, on_progress=on_progress, data={"url": target_url}
        )
        analysis_link = submit_res["data"]["links"]["self"]

        for poll_idx in range(1, MAX_POLLS + 1):
            _emit(
                on_progress,
                f"Polling VirusTotal analysis ({poll_idx}/{MAX_POLLS}) for {target_url[:55]}...",
            )
            report = vt_request("GET", analysis_link, api_key, on_progress=on_progress)
            attrs = (report or {}).get("data", {}).get("attributes", {})
            status = attrs.get("status")
            if status == "completed":
                stats = attrs.get("stats", {})
                return {
                    "status": "ok",
                    "source_mode": "fresh_scan",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": 0,
                    "verdict": _verdict_from_vt_stats(stats),
                    "permalink": permalink,
                }

        return {
            "status": "timeout",
            "verdict": "unknown",
            "error": "VirusTotal analysis did not finish within polling window.",
            "permalink": permalink,
        }
    except requests.exceptions.RequestException as exc:
        return {
            "status": "error",
            "verdict": "unknown",
            "error": f"Network/API error: {exc}",
            "permalink": permalink,
        }
    except (KeyError, ValueError, TypeError) as exc:
        return {
            "status": "error",
            "verdict": "unknown",
            "error": f"Unexpected VirusTotal response: {exc}",
            "permalink": permalink,
        }


def check_hash_virustotal(
    sha256: str,
    api_key: str,
    on_progress: ProgressCallback = None,
) -> dict:
    """Privacy-safe SHA-256 hash lookup on VirusTotal (never uploads attachment bytes)."""
    permalink = f"https://www.virustotal.com/gui/file/{sha256}"
    try:
        _emit(on_progress, f"Checking attachment hash {sha256[:12]}… on VirusTotal...")
        res = vt_request(
            "GET",
            VT_FILE_ENDPOINT.format(sha256=sha256),
            api_key,
            on_progress=on_progress,
            allow_404=True,
        )
        if res is None:
            return {
                "status": "not_found",
                "verdict": "unknown",
                "note": "File hash has not been previously submitted to VirusTotal.",
                "permalink": permalink,
            }
        attrs = res.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "status": "ok",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "meaningful_name": attrs.get("meaningful_name", ""),
            "type_description": attrs.get("type_description", ""),
            "verdict": _verdict_from_vt_stats(stats),
            "permalink": permalink,
        }
    except requests.exceptions.RequestException as exc:
        return {
            "status": "error",
            "verdict": "unknown",
            "error": f"VirusTotal hash lookup error: {exc}",
            "permalink": permalink,
        }


def scan_url_urlscan(
    target_url: str,
    api_key: str,
    visibility: str = "unlisted",
    on_progress: ProgressCallback = None,
) -> dict:
    """Submit a URL to urlscan.io and poll for live browser/DOM analysis."""
    headers = {
        "API-Key": api_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    payload = {"url": target_url, "visibility": visibility}

    try:
        _emit(on_progress, f"Submitting {target_url[:65]} to urlscan.io...")
        response = requests.post(
            URLSCAN_SCAN_ENDPOINT, headers=headers, json=payload, timeout=REQUEST_TIMEOUT
        )
        if response.status_code == 400 and visibility != "public":
            # Fall back to public scan if the account tier does not allow unlisted scans
            payload["visibility"] = "public"
            response = requests.post(
                URLSCAN_SCAN_ENDPOINT, headers=headers, json=payload, timeout=REQUEST_TIMEOUT
            )

        if response.status_code == 400:
            # e.g., urlscan prevents scanning allowlisted high-reputation domains or unresolvable hosts
            try:
                err_body = response.json()
                desc = err_body.get("description") or err_body.get("message") or response.text
            except Exception:
                desc = response.text
            return {
                "status": "skipped_by_api",
                "verdict": "clean",
                "score": 0,
                "malicious": False,
                "note": f"urlscan.io skipped scan: {desc}",
                "categories": [],
                "brands": [],
                "server_ip": "N/A",
                "country": "N/A",
                "report_url": "",
                "screenshot_url": "",
            }

        response.raise_for_status()
        submission = response.json()
        scan_uuid = submission.get("uuid", "")
        fallback_report_url = submission.get("result", "")

        result_url = URLSCAN_RESULT_ENDPOINT.format(uuid=scan_uuid)
        poll_headers = {"API-Key": api_key, "Accept": "application/json"}

        _emit(on_progress, f"urlscan.io rendering page (UUID {scan_uuid[:8]}…), waiting {URLSCAN_POLL_INTERVAL}s...")
        time.sleep(URLSCAN_POLL_INTERVAL)

        for poll_idx in range(1, MAX_POLLS + 1):
            poll_res = requests.get(result_url, headers=poll_headers, timeout=REQUEST_TIMEOUT)
            if poll_res.status_code == 200:
                report = poll_res.json()
                overall = report.get("verdicts", {}).get("overall", {})
                score = overall.get("score", 0)
                malicious = bool(overall.get("malicious", False))
                categories = overall.get("categories", []) or []
                brands = overall.get("brands", []) or []
                page = report.get("page", {})
                task = report.get("task", {})
                report_url = task.get("reportURL") or fallback_report_url

                if malicious or score >= 50:
                    verdict = "malicious"
                elif score > 0:
                    verdict = "suspicious"
                else:
                    verdict = "clean"

                return {
                    "status": "ok",
                    "uuid": scan_uuid,
                    "score": score,
                    "malicious": malicious,
                    "verdict": verdict,
                    "categories": categories,
                    "brands": brands,
                    "server_ip": page.get("ip") or "N/A",
                    "country": page.get("country") or "N/A",
                    "server": page.get("server") or "",
                    "domain": page.get("domain") or "",
                    "report_url": report_url,
                    "screenshot_url": task.get("screenshotURL")
                    or (f"https://urlscan.io/screenshots/{scan_uuid}.png" if scan_uuid else ""),
                }

            if poll_res.status_code == 404:
                _emit(
                    on_progress,
                    f"urlscan.io still rendering ({poll_idx}/{MAX_POLLS}), waiting {URLSCAN_POLL_INTERVAL}s...",
                )
                time.sleep(URLSCAN_POLL_INTERVAL)
                continue

            poll_res.raise_for_status()

        return {
            "status": "timeout",
            "uuid": scan_uuid,
            "verdict": "unknown",
            "error": "urlscan.io scan still in progress.",
            "report_url": fallback_report_url,
            "screenshot_url": f"https://urlscan.io/screenshots/{scan_uuid}.png" if scan_uuid else "",
        }
    except requests.exceptions.RequestException as exc:
        return {
            "status": "error",
            "verdict": "unknown",
            "error": f"urlscan.io API error: {exc}",
        }
    except (KeyError, ValueError, TypeError) as exc:
        return {
            "status": "error",
            "verdict": "unknown",
            "error": f"Unexpected urlscan.io response: {exc}",
        }


def scan_ip_abuseipdb(
    ip: str,
    api_key: str,
    max_age_days: int = 90,
    on_progress: ProgressCallback = None,
) -> dict:
    """Query AbuseIPDB v2 for an IP address reputation report."""
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {
        "ipAddress": ip,
        "maxAgeInDays": str(max_age_days),
        "verbose": "",
    }
    permalink = f"https://www.abuseipdb.com/check/{ip}"
    try:
        _emit(on_progress, f"Checking IP {ip} on AbuseIPDB...")
        response = requests.get(
            ABUSEIPDB_ENDPOINT, headers=headers, params=params, timeout=REQUEST_TIMEOUT
        )
        response.raise_for_status()
        data = response.json().get("data", {})

        score = int(data.get("abuseConfidenceScore", 0) or 0)
        total_reports = int(data.get("totalReports", 0) or 0)
        distinct_users = int(data.get("numDistinctUsers", 0) or 0)
        is_tor = bool(data.get("isTor", False))
        is_whitelisted = bool(data.get("isWhitelisted", False))

        if score >= 50 or is_tor:
            verdict = "malicious"
        elif score > 0 or (total_reports > 0 and not is_whitelisted):
            verdict = "suspicious"
        else:
            verdict = "clean"

        return {
            "status": "ok",
            "ip": ip,
            "abuse_score": score,
            "total_reports": total_reports,
            "distinct_users": distinct_users,
            "country": data.get("countryName") or data.get("countryCode") or "Unknown",
            "country_code": data.get("countryCode") or "",
            "isp": data.get("isp") or "Unknown",
            "usage_type": data.get("usageType") or "Unknown",
            "domain": data.get("domain") or "N/A",
            "is_tor": is_tor,
            "is_whitelisted": is_whitelisted,
            "last_reported": data.get("lastReportedAt") or "Never",
            "verdict": verdict,
            "permalink": permalink,
        }
    except requests.exceptions.RequestException as exc:
        return {
            "status": "error",
            "ip": ip,
            "verdict": "unknown",
            "error": f"AbuseIPDB API error: {exc}",
            "permalink": permalink,
        }
    except (KeyError, ValueError, TypeError) as exc:
        return {
            "status": "error",
            "ip": ip,
            "verdict": "unknown",
            "error": f"Unexpected AbuseIPDB response: {exc}",
            "permalink": permalink,
        }


# ---------------- URL Shortener & Redirect Chain Unrolling ----------------
URL_SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
    "lnkd.in", "bl.ink", "s.id", "v.gd", "qr.ae", "t.ly", "clck.ru",
}

OPEN_REDIRECT_PARAMS = {
    "redirect", "redirect_uri", "redirect_url", "url", "next",
    "target", "dest", "destination", "continue", "return", "return_to",
    "goto", "out", "link",
}

META_REFRESH_REGEX = re.compile(
    r'<meta\b[^>]*http-equiv\s*=\s*["\']?refresh["\']?[^>]*content\s*=\s*["\'][^"\']*url\s*=\s*([^"\'\s>;]+)',
    re.I,
)


def extract_open_redirect_param(url: str) -> str | None:
    """Check if a URL embeds another HTTP(S) destination in a redirect query parameter."""
    try:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        for key, vals in qs.items():
            if key.lower() in OPEN_REDIRECT_PARAMS and vals:
                candidate = unquote(vals[0]).strip()
                if candidate.lower().startswith(("http://", "https://")):
                    return candidate
    except Exception:
        pass
    return None


def unroll_url_redirects(
    target_url: str,
    max_hops: int = 6,
    on_progress: ProgressCallback = None,
) -> dict:
    """
    Follow HTTP 301/302/303/307/308 redirects, meta-refresh tags, and open-redirect
    query parameters to expose the final landing URL.
    """
    initial_host = (urlparse(target_url).hostname or "").lower()
    is_shortener = initial_host in URL_SHORTENER_HOSTS
    open_redir_target = extract_open_redirect_param(target_url)

    chain: list[str] = [target_url]
    current = target_url
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) D3tect-LinkInspector/2.0",
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    }

    try:
        _emit(on_progress, f"Unrolling redirect chain for {target_url[:60]}...")
        for _ in range(max_hops):
            resp = requests.get(
                current,
                headers=headers,
                allow_redirects=False,
                stream=True,
                timeout=8,
            )
            status = resp.status_code
            location = resp.headers.get("Location", "").strip()
            if status in (301, 302, 303, 307, 308) and location:
                resp.close()
                next_url = urljoin(current, location)
                if next_url in chain:
                    break
                chain.append(next_url)
                current = next_url
                continue

            # Check small HTML bodies for <meta http-equiv="refresh" content="0;url=...">
            ctype = resp.headers.get("Content-Type", "").lower()
            if status == 200 and "text/html" in ctype:
                chunk = b""
                for part in resp.iter_content(chunk_size=2048):
                    chunk += part
                    if len(chunk) >= 4096:
                        break
                resp.close()
                m = META_REFRESH_REGEX.search(chunk.decode("utf-8", errors="ignore"))
                if m:
                    next_url = urljoin(current, m.group(1).strip("'\""))
                    if next_url not in chain and next_url.lower().startswith(("http://", "https://")):
                        chain.append(next_url)
                        current = next_url
                        continue
            else:
                resp.close()
            break
    except Exception:
        # If network hop failed or timed out, still append embedded open-redirect target if present
        if open_redir_target and open_redir_target not in chain:
            chain.append(open_redir_target)
            current = open_redir_target

    if open_redir_target and open_redir_target not in chain and len(chain) == 1:
        chain.append(open_redir_target)
        current = open_redir_target

    final_url = chain[-1]
    final_host = (urlparse(final_url).hostname or "").lower()
    cross_domain = bool(initial_host and final_host and initial_host != final_host)

    return {
        "initial_url": target_url,
        "final_url": final_url,
        "final_hostname": final_host,
        "chain": chain,
        "hop_count": len(chain) - 1,
        "is_shortener": is_shortener,
        "open_redirect_param": open_redir_target or "",
        "cross_domain": cross_domain,
    }


# ---------------- Free RDAP Domain Age Lookup (No API Key Required) ----------------
SKIP_RDAP_DOMAINS = {
    "gmail.com", "google.com", "outlook.com", "microsoft.com", "live.com",
    "office.com", "yahoo.com", "icloud.com", "apple.com", "example.com",
    "example.org", "example.net",
}


def lookup_domain_rdap(
    registrable_domain: str,
    on_progress: ProgressCallback = None,
) -> dict:
    """
    Query public RDAP (https://rdap.org/domain/<domain>) for domain registration date
    and flag Newly Registered Domains (NRDs).
    """
    dom = (registrable_domain or "").lower().strip(".")
    if not dom or "." not in dom or dom in SKIP_RDAP_DOMAINS:
        return {
            "status": "skipped",
            "domain": dom,
            "age_days": None,
            "registered_at": "",
            "registrar": "",
            "is_nrd": False,
            "is_young": False,
            "verdict": "clean",
        }

    try:
        _emit(on_progress, f"Checking domain registration age via RDAP for {dom}...")
        resp = requests.get(
            f"https://rdap.org/domain/{dom}",
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=12,
        )
        if resp.status_code == 404:
            return {
                "status": "not_found",
                "domain": dom,
                "age_days": None,
                "registered_at": "",
                "registrar": "",
                "is_nrd": False,
                "is_young": False,
                "verdict": "unknown",
                "note": "Domain not found in RDAP registry.",
            }
        resp.raise_for_status()
        data = resp.json()

        reg_date_str = ""
        for evt in data.get("events", []):
            action = (evt.get("eventAction") or "").lower()
            if action in ("registration", "registered"):
                reg_date_str = evt.get("eventDate", "")
                break

        registrar = ""
        for ent in data.get("entities", []):
            roles = [r.lower() for r in ent.get("roles", [])]
            if "registrar" in roles:
                vcard = ent.get("vcardArray", [])
                if len(vcard) == 2 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                            registrar = str(prop[3])
                            break
                if not registrar and ent.get("handle"):
                    registrar = str(ent["handle"])
                break

        age_days: int | None = None
        if reg_date_str:
            try:
                norm_iso = reg_date_str.replace("Z", "+00:00")
                reg_dt = datetime.fromisoformat(norm_iso)
                if reg_dt.tzinfo is None:
                    reg_dt = reg_dt.replace(tzinfo=timezone.utc)
                age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)
            except Exception:
                pass

        is_nrd = age_days is not None and age_days <= 30
        is_young = age_days is not None and 30 < age_days <= 90

        if is_nrd:
            verdict = "malicious" if age_days <= 14 else "suspicious"
        elif is_young:
            verdict = "suspicious"
        else:
            verdict = "clean"

        return {
            "status": "ok",
            "domain": dom,
            "registered_at": reg_date_str[:10] if reg_date_str else "",
            "age_days": age_days,
            "registrar": registrar or "Unknown",
            "is_nrd": is_nrd,
            "is_young": is_young,
            "verdict": verdict,
        }
    except Exception as exc:
        return {
            "status": "error",
            "domain": dom,
            "age_days": None,
            "registered_at": "",
            "registrar": "",
            "is_nrd": False,
            "is_young": False,
            "verdict": "unknown",
            "error": f"RDAP lookup failed: {exc}",
        }

