import sqlite3
from pathlib import Path
from typing import Iterable, List, Optional, Tuple


class Rec0nxDB:
    """
    Lightweight SQLite helper.
    Stores targets, ports, vulnerabilities, SSL/WAF issues, exploits, and compliance flags.
    """

    def __init__(self, path: str = "recon.db") -> None:
        self.db_path = Path(path)
        self._ensure_db()

    def _ensure_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS targets(
                    id INTEGER PRIMARY KEY,
                    target TEXT UNIQUE
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ports(
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER,
                    port INTEGER,
                    proto TEXT,
                    service TEXT,
                    product TEXT,
                    state TEXT,
                    reason TEXT,
                    FOREIGN KEY(target_id) REFERENCES targets(id)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS vulnerabilities(
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER,
                    port INTEGER,
                    cve_id TEXT,
                    cvss REAL,
                    severity TEXT,
                    description TEXT,
                    mitre_technique TEXT,
                    FOREIGN KEY(target_id) REFERENCES targets(id)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS exploits(
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER,
                    port INTEGER,
                    cve_id TEXT,
                    suggestion TEXT,
                    reference TEXT,
                    FOREIGN KEY(target_id) REFERENCES targets(id)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ssl_issues(
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER,
                    issue TEXT,
                    details TEXT,
                    FOREIGN KEY(target_id) REFERENCES targets(id)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS waf_detections(
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER,
                    vendor TEXT,
                    evidence TEXT,
                    FOREIGN KEY(target_id) REFERENCES targets(id)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS compliance(
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER,
                    framework TEXT,
                    control TEXT,
                    status TEXT,
                    details TEXT,
                    FOREIGN KEY(target_id) REFERENCES targets(id)
                )
                """
            )
            conn.commit()

    def upsert_target(self, target: str) -> int:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.execute("INSERT OR IGNORE INTO targets(target) VALUES (?)", (target,))
            conn.commit()
            cur.execute("SELECT id FROM targets WHERE target=?", (target,))
            return int(cur.fetchone()[0])

    def save_ports(self, target_id: int, records: Iterable[Tuple]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.executemany(
                """
                INSERT INTO ports(target_id, port, proto, service, product, state, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ((target_id, *r) for r in records),
            )
            conn.commit()

    def save_vulns(self, target_id: int, vulns: Iterable[Tuple]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.executemany(
                """
                INSERT INTO vulnerabilities(target_id, port, cve_id, cvss, severity, description, mitre_technique)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ((target_id, *v) for v in vulns),
            )
            conn.commit()

    def save_exploits(self, target_id: int, rows: Iterable[Tuple[int, str, str, str]]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.executemany(
                "INSERT INTO exploits(target_id, port, cve_id, suggestion, reference) VALUES (?, ?, ?, ?, ?)",
                ((target_id, *r) for r in rows),
            )
            conn.commit()

    def save_ssl_issues(self, target_id: int, issues: Iterable[Tuple[str, str]]) -> None:
        issues = list(issues)
        if not issues:
            return
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.executemany(
                "INSERT INTO ssl_issues(target_id, issue, details) VALUES (?, ?, ?)",
                ((target_id, issue, details) for issue, details in issues),
            )
            conn.commit()

    def save_waf(self, target_id: int, vendor: Optional[str], evidence: Optional[str]) -> None:
        if not vendor:
            return
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO waf_detections(target_id, vendor, evidence) VALUES (?, ?, ?)",
                (target_id, vendor, evidence or ""),
            )
            conn.commit()

    def save_compliance(self, target_id: int, findings: Iterable[Tuple[str, str, str, str]]) -> None:
        findings = list(findings)
        if not findings:
            return
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.executemany(
                "INSERT INTO compliance(target_id, framework, control, status, details) VALUES (?, ?, ?, ?, ?)",
                ((target_id, *f) for f in findings),
            )
            conn.commit()

    def fetch_summary(self) -> List[Tuple]:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT t.target,
                       COUNT(DISTINCT p.id) as open_ports,
                       COUNT(DISTINCT v.id) as vulns,
                       COUNT(DISTINCT s.id) as ssl_flags,
                       COUNT(DISTINCT w.id) as waf_flags
                FROM targets t
                LEFT JOIN ports p ON p.target_id = t.id
                LEFT JOIN vulnerabilities v ON v.target_id = t.id
                LEFT JOIN ssl_issues s ON s.target_id = t.id
                LEFT JOIN waf_detections w ON w.target_id = t.id
                GROUP BY t.target
                """
            )
            return cur.fetchall()
