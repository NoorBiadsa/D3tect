"""Live IMAP email inbox monitor for automatic real-time phishing inspection."""

import imaplib
import re
import ssl
import threading
import time
from datetime import datetime

from .config import get_imap_defaults
from .scanner import EventBus, ScanManager
from .storage import Storage

FOLDER_LIST_REGEX = re.compile(r'\((?P<flags>[^)]*)\)\s+"?(?P<delim>[^"\s]+)"?\s+(?P<name>.+)$')


def _quote_folder(folder: str) -> str:
    folder = (folder or "INBOX").strip()
    if " " in folder and not (folder.startswith('"') and folder.endswith('"')):
        return f'"{folder}"'
    return folder


def _friendly_imap_error(exc: Exception, host: str = "") -> str:
    raw = str(exc)
    lower = raw.lower()
    if "application-specific password" in lower or (
        "gmail" in host.lower() and ("invalid credentials" in lower or "authenticationfailed" in lower)
    ):
        return (
            f"Authentication failed ({raw}). For Gmail, enable 2-Step Verification and use a "
            "16-character Google App Password rather than your regular account password."
        )
    if "authenticationfailed" in lower or "login failed" in lower or "invalid credentials" in lower:
        return f"Authentication failed: {raw}. Verify your email address, App Password, and that IMAP is enabled."
    return raw


class ImapMonitor:
    """Polls an IMAP mailbox in read-only mode and automatically scans incoming emails."""

    def __init__(self, storage: Storage, scanner: ScanManager, event_bus: EventBus):
        self.storage = storage
        self.scanner = scanner
        self.events = event_bus

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None

        defaults = get_imap_defaults()
        self._config: dict = defaults
        self._running = False
        self._state = "stopped"  # stopped | connecting | watching | polling | error
        self._last_checked: str | None = None
        self._last_error: str = ""
        self._emails_captured: int = 0
        self._inbox_total: int | None = None
        self._activity_log: list[str] = []

    def _ts(self) -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _log(self, message: str) -> None:
        with self._lock:
            self._activity_log.append(f"[{self._ts()}] {message}")
            if len(self._activity_log) > 120:
                self._activity_log = self._activity_log[-120:]
        self._broadcast_status()

    def get_status(self) -> dict:
        with self._lock:
            cfg = self._config
            return {
                "running": self._running,
                "state": self._state,
                "host": cfg.get("host", "imap.gmail.com"),
                "port": int(cfg.get("port", 993)),
                "user": cfg.get("user", ""),
                "has_password": bool(cfg.get("password")),
                "folder": cfg.get("folder", "INBOX"),
                "poll_interval": int(cfg.get("poll_interval", 30)),
                "use_ssl": bool(cfg.get("use_ssl", True)),
                "initial_mode": cfg.get("initial_mode", "new_only"),
                "last_checked": self._last_checked,
                "last_error": self._last_error,
                "emails_captured": self._emails_captured,
                "inbox_total": self._inbox_total,
                "logs": list(self._activity_log[-40:]),
            }

    def _broadcast_status(self) -> None:
        self.events.publish("imap_status", self.get_status())

    def update_config(self, partial: dict) -> dict:
        with self._lock:
            merged = dict(self._config)
            for k in ("host", "user", "folder", "initial_mode"):
                if k in partial and partial[k] is not None:
                    merged[k] = str(partial[k]).strip()
            if "port" in partial and partial["port"]:
                merged["port"] = int(partial["port"])
            if "poll_interval" in partial and partial["poll_interval"]:
                merged["poll_interval"] = max(10, int(partial["poll_interval"]))
            if "use_ssl" in partial and partial["use_ssl"] is not None:
                merged["use_ssl"] = bool(partial["use_ssl"])
            if "password" in partial and partial["password"]:
                merged["password"] = str(partial["password"])
            if not merged.get("folder"):
                merged["folder"] = "INBOX"
            self._config = merged
            return dict(self._config)

    def _connect_and_select(self, cfg: dict):
        host = cfg.get("host", "").strip()
        port = int(cfg.get("port", 993))
        user = cfg.get("user", "").strip()
        password = cfg.get("password", "")
        use_ssl = bool(cfg.get("use_ssl", True))
        folder = cfg.get("folder", "INBOX") or "INBOX"

        if not host or not user or not password:
            raise ValueError("IMAP host, email address, and password/App Password are required.")

        if use_ssl:
            ctx = ssl.create_default_context()
            conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=20)
        else:
            conn = imaplib.IMAP4(host, port, timeout=20)
            try:
                conn.starttls(ssl_context=ssl.create_default_context())
            except Exception:
                pass

        try:
            conn.login(user, password)
        except imaplib.IMAP4.error:
            # Retry stripping spaces if user pasted a grouped App Password (e.g. "abcd efgh ijkl mnop")
            compact = password.replace(" ", "")
            if compact != password:
                conn.login(user, compact)
            else:
                raise

        typ, data = conn.select(_quote_folder(folder), readonly=True)
        if typ != "OK":
            conn.logout()
            raise RuntimeError(f"Could not open folder '{folder}': {data}")

        msg_count = int(data[0].decode("ascii", errors="ignore") or "0") if data and data[0] else 0
        uidval_resp = conn.response("UIDVALIDITY")[1]
        uidvalidity = (
            uidval_resp[0].decode("ascii", errors="ignore")
            if (uidval_resp and uidval_resp[0])
            else "1"
        )
        return conn, msg_count, uidvalidity

    def test_connection(self, cfg_override: dict | None = None) -> dict:
        cfg = self.update_config(cfg_override) if cfg_override else dict(self._config)
        host = cfg.get("host", "")
        conn = None
        try:
            conn, msg_count, uidvalidity = self._connect_and_select(cfg)
            folders: list[str] = []
            try:
                typ, fdata = conn.list()
                if typ == "OK" and fdata:
                    for item in fdata[:25]:
                        if not isinstance(item, bytes):
                            continue
                        line = item.decode("utf-8", errors="ignore")
                        m = FOLDER_LIST_REGEX.search(line)
                        if m:
                            fname = m.group("name").strip().strip('"')
                            folders.append(fname)
            except Exception:
                pass
            with self._lock:
                self._inbox_total = msg_count
                self._last_error = ""
            self._log(
                f"Connection test succeeded for {cfg.get('user')}@{host} ({cfg.get('folder')}: {msg_count} messages)."
            )
            return {
                "ok": True,
                "message_count": msg_count,
                "uidvalidity": uidvalidity,
                "folders": folders or ["INBOX"],
            }
        except Exception as exc:
            friendly = _friendly_imap_error(exc, host=host)
            with self._lock:
                self._last_error = friendly
            self._log(f"Connection test failed: {friendly}")
            return {"ok": False, "error": friendly}
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass

    def _fetch_uid_bytes(self, conn, uid: int) -> bytes | None:
        typ, msg_data = conn.uid("fetch", str(uid), "(BODY.PEEK[])")
        if typ != "OK" or not msg_data:
            return None
        for part in msg_data:
            if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                return bytes(part[1])
        return None

    def _list_all_uids(self, conn) -> list[int]:
        typ, data = conn.uid("search", None, "ALL")
        if typ != "OK" or not data or not data[0]:
            return []
        raw_tokens = data[0].split()
        uids = []
        for tok in raw_tokens:
            try:
                uids.append(int(tok))
            except ValueError:
                pass
        uids.sort()
        return uids

    def fetch_latest(self, count: int = 3, cfg_override: dict | None = None) -> dict:
        """Immediately pull and scan the newest N messages from the configured folder."""
        cfg = self.update_config(cfg_override) if cfg_override else dict(self._config)
        count = max(1, min(10, int(count)))
        host = cfg.get("host", "")
        folder = cfg.get("folder", "INBOX")
        account_folder = f"{host.lower()}|{cfg.get('user', '').lower()}|{folder}"

        conn = None
        try:
            conn, msg_count, uidvalidity = self._connect_and_select(cfg)
            all_uids = self._list_all_uids(conn)
            target_uids = all_uids[-count:] if all_uids else []

            queued_scans = []
            for uid in reversed(target_uids):
                raw_bytes = self._fetch_uid_bytes(conn, uid)
                if not raw_bytes:
                    continue
                scan = self.scanner.enqueue_email_bytes(
                    raw_bytes,
                    source="imap_live",
                    source_ref=f"{folder} (UID {uid})",
                    force_refresh=False,
                )
                queued_scans.append(scan)

            if target_uids:
                self.storage.mark_uids_seen(account_folder, uidvalidity, target_uids)

            with self._lock:
                self._inbox_total = msg_count
                self._emails_captured += len(queued_scans)
                self._last_error = ""

            self._log(
                f"Fetched and queued {len(queued_scans)} recent email(s) from {folder}."
            )
            return {"ok": True, "queued": len(queued_scans), "scans": queued_scans}
        except Exception as exc:
            friendly = _friendly_imap_error(exc, host=host)
            with self._lock:
                self._last_error = friendly
            self._log(f"Fetch latest failed: {friendly}")
            return {"ok": False, "error": friendly}
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass

    def start(self, cfg_override: dict | None = None) -> dict:
        with self._lock:
            if cfg_override:
                self.update_config(cfg_override)
            cfg = dict(self._config)
            if not cfg.get("host") or not cfg.get("user") or not cfg.get("password"):
                return {
                    "ok": False,
                    "error": "Please provide IMAP host, email address, and App Password.",
                }
            if self._running and self._thread and self._thread.is_alive():
                self._wake_event.set()
                return {"ok": True, "status": self.get_status()}

            self._stop_event.clear()
            self._wake_event.clear()
            self._running = True
            self._state = "connecting"
            self._last_error = ""
            self._thread = threading.Thread(
                target=self._monitor_loop, name="D3tect-ImapMonitor", daemon=True
            )
            self._thread.start()

        self._log(
            f"Starting live inbox monitor for {cfg.get('user')} on {cfg.get('host')}:{cfg.get('port')} ({cfg.get('folder')})..."
        )
        return {"ok": True, "status": self.get_status()}

    def stop(self) -> dict:
        with self._lock:
            was_running = self._running
            self._running = False
            self._state = "stopped"
            self._stop_event.set()
            self._wake_event.set()
        if was_running:
            self._log("Live inbox monitor stopped.")
        else:
            self._broadcast_status()
        return {"ok": True, "status": self.get_status()}

    def check_now(self) -> dict:
        with self._lock:
            if not self._running:
                return {"ok": False, "error": "Live monitor is not running. Start it first or use Fetch Latest."}
            self._wake_event.set()
        self._log("Manual inbox poll triggered.")
        return {"ok": True, "status": self.get_status()}

    def _monitor_loop(self) -> None:
        first_cycle = True
        while not self._stop_event.is_set():
            with self._lock:
                cfg = dict(self._config)
                self._state = "polling"
            self._broadcast_status()

            host = cfg.get("host", "")
            folder = cfg.get("folder", "INBOX")
            account_folder = f"{host.lower()}|{cfg.get('user', '').lower()}|{folder}"
            initial_mode = cfg.get("initial_mode", "new_only")

            conn = None
            try:
                conn, msg_count, uidvalidity = self._connect_and_select(cfg)
                all_uids = self._list_all_uids(conn)
                has_baseline = self.storage.has_seen_imap_uids_for_folder(account_folder, uidvalidity)

                if not has_baseline and first_cycle:
                    if initial_mode == "latest_3" and all_uids:
                        baseline_uids = all_uids[:-3]
                        to_scan_uids = all_uids[-3:]
                        self.storage.mark_uids_seen(account_folder, uidvalidity, baseline_uids)
                        self._log(
                            f"Connected to {folder} ({msg_count} messages). Scanning latest {len(to_scan_uids)} email(s) and watching for new arrivals..."
                        )
                    else:
                        self.storage.mark_uids_seen(account_folder, uidvalidity, all_uids)
                        to_scan_uids = []
                        self._log(
                            f"Connected to {folder} ({msg_count} existing messages baselined). Watching live for new incoming emails..."
                        )
                else:
                    seen = self.storage.get_seen_uids(account_folder, uidvalidity)
                    to_scan_uids = [u for u in all_uids if u not in seen]
                    # Safety cap if mailbox had a sudden burst of >15 messages while offline
                    if len(to_scan_uids) > 15:
                        skipped = to_scan_uids[:-15]
                        to_scan_uids = to_scan_uids[-15:]
                        self.storage.mark_uids_seen(account_folder, uidvalidity, skipped)
                        self._log(
                            f"Burst protection: skipped {len(skipped)} older email(s), scanning newest 15."
                        )

                captured_now = 0
                for uid in to_scan_uids:
                    if self._stop_event.is_set():
                        break
                    raw_bytes = self._fetch_uid_bytes(conn, uid)
                    self.storage.mark_uids_seen(account_folder, uidvalidity, [uid])
                    if raw_bytes:
                        scan = self.scanner.enqueue_email_bytes(
                            raw_bytes,
                            source="imap_live",
                            source_ref=f"{folder} (UID {uid})",
                            force_refresh=False,
                        )
                        captured_now += 1
                        self._log(
                            f"New email detected (UID {uid}): '{scan.get('subject')}' from {scan.get('sender')} — queued for inspection."
                        )

                with self._lock:
                    self._inbox_total = msg_count
                    self._emails_captured += captured_now
                    self._last_checked = datetime.now().isoformat(timespec="seconds")
                    self._last_error = ""
                    if self._running:
                        self._state = "watching"
                first_cycle = False
                self._broadcast_status()

            except Exception as exc:
                friendly = _friendly_imap_error(exc, host=host)
                with self._lock:
                    self._last_error = friendly
                    self._last_checked = datetime.now().isoformat(timespec="seconds")
                    if self._running:
                        self._state = "error"
                self._log(f"Poll error: {friendly}")
            finally:
                if conn is not None:
                    try:
                        conn.logout()
                    except Exception:
                        pass

            if self._stop_event.is_set():
                break

            interval = max(10, int(cfg.get("poll_interval", 30)))
            self._wake_event.clear()
            self._wake_event.wait(timeout=interval)

        with self._lock:
            self._running = False
            self._state = "stopped"
        self._broadcast_status()
