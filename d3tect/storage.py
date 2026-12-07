"""SQLite persistence for scan history, indicator TTL caching, and IMAP UID deduplication."""

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .config import DB_PATH

MAX_RAW_EML_BYTES = 5 * 1024 * 1024  # Cap stored raw .eml bytes at 5 MB


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Storage:
    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._init_schema()
            self._recover_interrupted_scans()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                source TEXT NOT NULL,
                source_ref TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                sender TEXT DEFAULT '',
                recipient TEXT DEFAULT '',
                email_date TEXT DEFAULT '',
                status TEXT NOT NULL,
                progress_pct INTEGER DEFAULT 0,
                progress_msg TEXT DEFAULT '',
                verdict TEXT DEFAULT 'pending',
                risk_score INTEGER DEFAULT 0,
                url_count INTEGER DEFAULT 0,
                ip_count INTEGER DEFAULT 0,
                attachment_count INTEGER DEFAULT 0,
                raw_eml BLOB,
                report_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);

            CREATE TABLE IF NOT EXISTS indicator_cache (
                service TEXT NOT NULL,
                indicator TEXT NOT NULL,
                result_json TEXT NOT NULL,
                cached_at REAL NOT NULL,
                PRIMARY KEY (service, indicator)
            );

            CREATE TABLE IF NOT EXISTS imap_seen_uids (
                account_folder TEXT NOT NULL,
                uidvalidity TEXT NOT NULL,
                uid INTEGER NOT NULL,
                seen_at REAL NOT NULL,
                PRIMARY KEY (account_folder, uidvalidity, uid)
            );
            """
        )
        self._conn.commit()

    def _recover_interrupted_scans(self) -> None:
        ts = now_iso()
        self._conn.execute(
            """
            UPDATE scans
               SET status = 'error',
                   progress_msg = 'Scan interrupted when server stopped. Click Re-scan to retry.',
                   updated_at = ?
             WHERE status IN ('queued', 'scanning')
            """,
            (ts,),
        )
        self._conn.commit()

    def create_scan(self, record: dict, raw_eml: bytes | None = None) -> dict:
        ts = now_iso()
        stored_blob = raw_eml if (raw_eml and len(raw_eml) <= MAX_RAW_EML_BYTES) else None
        report_str = json.dumps(record.get("report", {}), ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scans (
                    id, created_at, updated_at, source, source_ref,
                    subject, sender, recipient, email_date,
                    status, progress_pct, progress_msg, verdict, risk_score,
                    url_count, ip_count, attachment_count, raw_eml, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    ts,
                    ts,
                    record.get("source", "eml_upload"),
                    record.get("source_ref", ""),
                    record.get("subject", "(No Subject)"),
                    record.get("sender", ""),
                    record.get("recipient", ""),
                    record.get("email_date", ""),
                    record.get("status", "queued"),
                    int(record.get("progress_pct", 0)),
                    record.get("progress_msg", "Queued for analysis"),
                    record.get("verdict", "pending"),
                    int(record.get("risk_score", 0)),
                    int(record.get("url_count", 0)),
                    int(record.get("ip_count", 0)),
                    int(record.get("attachment_count", 0)),
                    stored_blob,
                    report_str,
                ),
            )
            self._conn.commit()
        return self.get_scan(record["id"], include_report=True)

    def update_scan(self, scan_id: str, **fields) -> dict | None:
        if not fields:
            return self.get_scan(scan_id, include_report=False)

        fields["updated_at"] = now_iso()
        if "report" in fields:
            fields["report_json"] = json.dumps(fields.pop("report"), ensure_ascii=False)

        allowed = {
            "updated_at",
            "status",
            "progress_pct",
            "progress_msg",
            "verdict",
            "risk_score",
            "url_count",
            "ip_count",
            "attachment_count",
            "subject",
            "sender",
            "recipient",
            "email_date",
            "report_json",
        }
        cols = [k for k in fields.keys() if k in allowed]
        if not cols:
            return None

        set_clause = ", ".join(f"{c} = ?" for c in cols)
        values = [fields[c] for c in cols] + [scan_id]

        with self._lock:
            self._conn.execute(f"UPDATE scans SET {set_clause} WHERE id = ?", values)
            self._conn.commit()
        return self.get_scan(scan_id, include_report=False)

    def _row_to_dict(self, row: sqlite3.Row, include_report: bool = False) -> dict:
        data = {
            "id": row["id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "source": row["source"],
            "source_ref": row["source_ref"],
            "subject": row["subject"],
            "sender": row["sender"],
            "recipient": row["recipient"],
            "email_date": row["email_date"],
            "status": row["status"],
            "progress_pct": row["progress_pct"],
            "progress_msg": row["progress_msg"],
            "verdict": row["verdict"],
            "risk_score": row["risk_score"],
            "url_count": row["url_count"],
            "ip_count": row["ip_count"],
            "attachment_count": row["attachment_count"],
            "can_rescan": row["raw_eml"] is not None or row["source"] == "quick_ioc",
        }
        if include_report:
            try:
                data["report"] = json.loads(row["report_json"])
            except Exception:
                data["report"] = {}
        return data

    def list_scans(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, created_at, updated_at, source, source_ref,
                       subject, sender, recipient, email_date,
                       status, progress_pct, progress_msg, verdict, risk_score,
                       url_count, ip_count, attachment_count,
                       CASE WHEN raw_eml IS NOT NULL THEN 1 ELSE NULL END AS raw_eml,
                       '{}' AS report_json
                  FROM scans
                 ORDER BY created_at DESC
                 LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_dict(r, include_report=False) for r in rows]

    def get_scan(self, scan_id: str, include_report: bool = True) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        if not row:
            return None
        return self._row_to_dict(row, include_report=include_report)

    def get_raw_eml(self, scan_id: str) -> bytes | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT raw_eml FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        return bytes(row["raw_eml"]) if (row and row["raw_eml"]) else None

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def clear_scans(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM scans WHERE status NOT IN ('queued', 'scanning')")
            self._conn.commit()
            return cur.rowcount

    def get_stats(self) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT verdict, status, source, COUNT(*) as cnt FROM scans GROUP BY verdict, status, source"
            ).fetchall()

        stats = {
            "total": 0,
            "clean": 0,
            "suspicious": 0,
            "malicious": 0,
            "active": 0,
            "live_imap": 0,
        }
        for r in rows:
            cnt = r["cnt"]
            stats["total"] += cnt
            if r["status"] in ("queued", "scanning"):
                stats["active"] += cnt
            elif r["verdict"] in ("clean", "suspicious", "malicious"):
                stats[r["verdict"]] += cnt
            if r["source"] == "imap_live":
                stats["live_imap"] += cnt
        return stats

    # ---------------- Indicator Cache ----------------
    def get_cached_indicator(self, service: str, indicator: str, ttl_seconds: int = 3600) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT result_json, cached_at FROM indicator_cache WHERE service = ? AND indicator = ?",
                (service, indicator),
            ).fetchone()
        if not row:
            return None
        if (time.time() - row["cached_at"]) > ttl_seconds:
            return None
        try:
            data = json.loads(row["result_json"])
            data["cached"] = True
            return data
        except Exception:
            return None

    def set_cached_indicator(self, service: str, indicator: str, result: dict) -> None:
        if result.get("status") != "ok":
            return  # Only cache successful completed lookups
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO indicator_cache (service, indicator, result_json, cached_at)
                VALUES (?, ?, ?, ?)
                """,
                (service, indicator, json.dumps(result, ensure_ascii=False), time.time()),
            )
            self._conn.commit()

    # ---------------- IMAP Seen UIDs ----------------
    def has_seen_imap_uids_for_folder(self, account_folder: str, uidvalidity: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM imap_seen_uids WHERE account_folder = ? AND uidvalidity = ? LIMIT 1",
                (account_folder, str(uidvalidity)),
            ).fetchone()
        return row is not None

    def get_seen_uids(self, account_folder: str, uidvalidity: str) -> set[int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT uid FROM imap_seen_uids WHERE account_folder = ? AND uidvalidity = ?",
                (account_folder, str(uidvalidity)),
            ).fetchall()
        return {int(r["uid"]) for r in rows}

    def mark_uids_seen(self, account_folder: str, uidvalidity: str, uids: list[int]) -> None:
        if not uids:
            return
        now = time.time()
        with self._lock:
            self._conn.executemany(
                """
                INSERT OR IGNORE INTO imap_seen_uids (account_folder, uidvalidity, uid, seen_at)
                VALUES (?, ?, ?, ?)
                """,
                [(account_folder, str(uidvalidity), int(u), now) for u in uids],
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

