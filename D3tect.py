"""
D3tect — Phishing Email & Live Inbox Threat Intelligence Analyzer.

Usage:
  1. Launch Web Dashboard GUI (default):
       python D3tect.py
       python D3tect.py --port 8080

  2. Scan a single .eml file in CLI mode:
       python D3tect.py suspicious.eml
"""

import argparse
import sys

from d3tect.config import get_api_keys
from d3tect.intel import scan_ip_abuseipdb, scan_url_urlscan, scan_url_virustotal
from d3tect.parser import extract_ips, extract_urls, parse_eml_file
from d3tect.server import run_web_dashboard


def _configure_utf8_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def print_vt_verdict(target: str, res: dict) -> None:
    malicious = res.get("malicious", 0)
    suspicious = res.get("suspicious", 0)
    harmless = res.get("harmless", 0)
    undetected = res.get("undetected", 0)

    print("\n" + "=" * 45)
    print("         VIRUSTOTAL SECURITY VERDICT         ")
    print("=" * 45)
    print(f"Target URL : {target}")
    print(f"Malicious  : {malicious} engines flagged this")
    print(f"Suspicious : {suspicious} engines found it odd")
    print(f"Harmless   : {harmless} engines cleared it")
    print(f"Undetected : {undetected} engines had no data")
    print(f"Report     : {res.get('permalink', 'N/A')}")

    if malicious > 0:
        print("\n🚨 WARNING: Malicious indicators detected! Exercise extreme caution!")
    elif suspicious > 0:
        print("\n⚠️  CAUTION: Some engines found this link suspicious.")
    else:
        print("\n✅ No engine flagged this link (not a guarantee of safety).")
    print("=" * 45 + "\n")


def print_urlscan_verdict(target: str, res: dict) -> None:
    score = res.get("score", 0)
    malicious = res.get("malicious", False)
    categories = ", ".join(res.get("categories", [])) or "None"
    brands = ", ".join(res.get("brands", [])) or "None"

    print("\n" + "=" * 45)
    print("          URLSCAN.IO SECURITY VERDICT        ")
    print("=" * 45)
    print(f"Target URL : {target}")
    print(f"Risk Score : {score} / 100")
    print(f"Malicious  : {'YES' if malicious else 'No'}")
    print(f"Categories : {categories}")
    print(f"Brands     : {brands}")
    print(f"Server IP  : {res.get('server_ip', 'N/A')} ({res.get('country', 'N/A')})")
    print(f"Full Report: {res.get('report_url') or 'N/A'}")

    if malicious or score >= 50:
        print("\n🚨 WARNING: urlscan.io flagged this URL as malicious/high-risk!")
    elif score > 0:
        print("\n⚠️  CAUTION: urlscan.io assigned a non-zero risk score.")
    else:
        print("\n✅ urlscan.io did not detect malicious activity.")
    print("=" * 45 + "\n")


def print_abuseipdb_verdict(ip: str, sources: list[str], res: dict) -> None:
    score = res.get("abuse_score", 0)
    total_reports = res.get("total_reports", 0)
    distinct_users = res.get("distinct_users", 0)
    is_tor = res.get("is_tor", False)

    print("\n" + "=" * 45)
    print("          ABUSEIPDB SECURITY VERDICT         ")
    print("=" * 45)
    print(f"IP Address       : {ip}")
    print(f"Found In         : {', '.join(sources)}")
    print(f"Abuse Confidence : {score}%")
    print(f"Total Reports    : {total_reports} (from {distinct_users} distinct reporters)")
    print(f"Last Reported    : {res.get('last_reported', 'Never')}")
    print(f"ISP / Org        : {res.get('isp', 'Unknown')} ({res.get('domain', 'N/A')})")
    print(f"Country          : {res.get('country', 'Unknown')}")
    print(f"Usage Type       : {res.get('usage_type', 'Unknown')}{' [TOR EXIT NODE]' if is_tor else ''}")

    if score >= 50 or is_tor:
        print("\n🚨 WARNING: High abuse confidence or Tor exit node detected!")
    elif score > 0 or total_reports > 0:
        print("\n⚠️  CAUTION: This IP has prior abuse reports on record.")
    else:
        print("\n✅ Clean: 0% abuse confidence on AbuseIPDB.")
    print("=" * 45 + "\n")


def run_cli(eml_path: str) -> None:
    keys = get_api_keys()
    vt_key = keys["virustotal"]
    us_key = keys["urlscan"]
    ab_key = keys["abuseipdb"]

    if not any([vt_key, us_key, ab_key]):
        sys.exit(
            "[-] No API keys found! Add VIRUSTOTAL_API_KEY, URLSCAN_API_KEY (or SCAN_IO_API_KEY), "
            "and/or ABUSEIPDB_API_KEY to your .env file."
        )

    missing_keys = []
    if not vt_key:
        missing_keys.append("VIRUSTOTAL_API_KEY")
    if not us_key:
        missing_keys.append("URLSCAN_API_KEY")
    if not ab_key:
        missing_keys.append("ABUSEIPDB_API_KEY")
    if missing_keys:
        print(f"[!] Note: Missing optional key(s) in .env (those checks will be skipped): {', '.join(missing_keys)}")

    try:
        msg = parse_eml_file(eml_path)
        print(f"[+] Successfully unrolled the scroll: {eml_path}")
    except FileNotFoundError:
        sys.exit(f"[-] Alas! No such scroll was found at path: {eml_path}")

    urls_found = extract_urls(msg)
    ip_sources = extract_ips(msg, urls_found, resolve_dns=True)

    if not urls_found:
        print("[-] No URLs found within this scroll.")
    else:
        print(f"[+] Total unique URLs harvested: {len(urls_found)}")
        print("[+] Commencing URL inspection...\n")

        for index, target in enumerate(urls_found, start=1):
            print(f"--- Inspecting Link [{index}/{len(urls_found)}] ---")
            print(f"Target URL : {target}")

            if vt_key:
                vt_res = scan_url_virustotal(
                    target, vt_key, on_progress=lambda m: print(f"    ...{m}")
                )
                if vt_res.get("status") == "ok":
                    print_vt_verdict(target, vt_res)
                else:
                    print(f"[-] VirusTotal issue: {vt_res.get('error', 'Timed out')}\n")

            if us_key:
                us_res = scan_url_urlscan(
                    target, us_key, on_progress=lambda m: print(f"    ...{m}")
                )
                if us_res.get("status") == "ok":
                    print_urlscan_verdict(target, us_res)
                elif us_res.get("status") == "skipped_by_api":
                    print(f"[!] {us_res.get('note')}\n")
                else:
                    print(f"[-] urlscan.io issue: {us_res.get('error', 'In progress')} ({us_res.get('report_url', '')})\n")

    if not ab_key:
        return

    if not ip_sources:
        print("[-] No public IP addresses found in headers, body, or URL hosts.")
        return

    print(f"[+] Total unique public IPs harvested: {len(ip_sources)}")
    print("[+] Commencing AbuseIPDB inspection...\n")

    for index, (ip, sources) in enumerate(ip_sources.items(), start=1):
        print(f"--- Inspecting IP [{index}/{len(ip_sources)}]: {ip} ---")
        ab_res = scan_ip_abuseipdb(ip, ab_key)
        if ab_res.get("status") == "ok":
            print_abuseipdb_verdict(ip, sources, ab_res)
        else:
            print(f"[-] AbuseIPDB issue for {ip}: {ab_res.get('error')}\n")


def main() -> None:
    _configure_utf8_stdout()
    parser = argparse.ArgumentParser(
        description="D3tect — Phishing Email & Live Inbox Security Analyzer (Web GUI + CLI)"
    )
    parser.add_argument(
        "eml_path",
        nargs="?",
        help="Optional path to an .eml file for CLI scanning. Omit to launch the Web Dashboard GUI.",
    )
    parser.add_argument("--gui", action="store_true", help="Launch the local Web Dashboard GUI")
    parser.add_argument("--host", default="127.0.0.1", help="Host address for Web Dashboard (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port for Web Dashboard (default: 8080)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser on startup")
    args = parser.parse_args()

    if args.eml_path and not args.gui:
        run_cli(args.eml_path)
    else:
        run_web_dashboard(host=args.host, port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
