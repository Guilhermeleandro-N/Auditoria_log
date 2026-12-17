"""Persistência de auditorias, incidentes e evidências em SQLite."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from utils.log_formatter import FORTALEZA_TZ

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "auditoria.db"


@dataclass(frozen=True)
class AuditRecord:
    id: int
    file_name: str
    file_path: str
    size_bytes: int
    mtime_ns: int
    started_at: str
    finished_at: str | None
    total_records: int
    valid_records: int
    invalid_records: int
    info_count: int
    warn_count: int
    error_count: int
    service_count: int
    status: str
    notes: str | None = None


def _now_iso() -> str:
    return datetime.now(FORTALEZA_TZ).isoformat(timespec="seconds")


def _connect(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def get_conn(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    conn = _connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                total_records INTEGER NOT NULL DEFAULT 0,
                valid_records INTEGER NOT NULL DEFAULT 0,
                invalid_records INTEGER NOT NULL DEFAULT 0,
                info_count INTEGER NOT NULL DEFAULT 0,
                warn_count INTEGER NOT NULL DEFAULT 0,
                error_count INTEGER NOT NULL DEFAULT 0,
                service_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'Em processamento',
                notes TEXT
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                occurred_at TEXT,
                affected_services TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'Média',
                status TEXT NOT NULL DEFAULT 'Aberto',
                created_at TEXT NOT NULL,
                FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS incident_evidences (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                audit_id INTEGER NOT NULL,
                line_no INTEGER,
                file_offset INTEGER,
                trace_id TEXT,
                order_id TEXT,
                event TEXT,
                timestamp_utc TEXT,
                service TEXT,
                status_code INTEGER,
                summary TEXT NOT NULL DEFAULT '',
                record_snapshot_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
            );
            """
        )
        _ensure_columns(conn)


def _ensure_columns(conn: sqlite3.Connection) -> None:
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(audits)").fetchall()}
    needed = {
        "info_count": "INTEGER NOT NULL DEFAULT 0",
        "warn_count": "INTEGER NOT NULL DEFAULT 0",
        "error_count": "INTEGER NOT NULL DEFAULT 0",
        "service_count": "INTEGER NOT NULL DEFAULT 0",
        "notes": "TEXT",
    }
    for name, coltype in needed.items():
        if name not in cols:
            conn.execute(f"ALTER TABLE audits ADD COLUMN {name} {coltype}")


def create_audit(*, file_name: str, file_path: str, size_bytes: int, mtime_ns: int,
                 total_records: int, valid_records: int, invalid_records: int,
                 info_count: int, warn_count: int, error_count: int, service_count: int,
                 status: str = "Concluída", notes: str | None = None,
                 db_path: Path | str = DEFAULT_DB_PATH) -> int:
    started_at = _now_iso()
    finished_at = started_at if status == "Concluída" else None
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO audits (
                file_name, file_path, size_bytes, mtime_ns, started_at, finished_at,
                total_records, valid_records, invalid_records,
                info_count, warn_count, error_count, service_count, status, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (file_name, file_path, size_bytes, mtime_ns, started_at, finished_at,
             total_records, valid_records, invalid_records,
             info_count, warn_count, error_count, service_count, status, notes),
        )
        return int(cur.lastrowid)


def update_audit_status(audit_id: int, *, status: str, notes: str | None = None,
                        finished: bool = True,
                        db_path: Path | str = DEFAULT_DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            UPDATE audits
               SET status = ?,
                   notes = COALESCE(?, notes),
                   finished_at = CASE WHEN ? THEN COALESCE(finished_at, ?) ELSE finished_at END
             WHERE id = ?
            """,
            (status, notes, 1 if finished else 0, _now_iso(), int(audit_id)),
        )


def get_audit(audit_id: int, db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM audits WHERE id = ?", (int(audit_id),)).fetchone()
        return dict(row) if row else None


def list_audits(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT a.*,
                   (SELECT COUNT(*) FROM incidents i WHERE i.audit_id = a.id) AS incident_count
              FROM audits a
             ORDER BY datetime(a.started_at) DESC, a.id DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def latest_audit_for_file(file_name: str, db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute(
            """
            SELECT a.*,
                   (SELECT COUNT(*) FROM incidents i WHERE i.audit_id = a.id) AS incident_count
              FROM audits a
             WHERE a.file_name = ?
             ORDER BY datetime(a.started_at) DESC, a.id DESC
             LIMIT 1
            """,
            (file_name,),
        ).fetchone()
        return dict(row) if row else None


def get_dashboard_summary(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                file_name,
                started_at,
                id,
                total_records,
                info_count,
                warn_count,
                error_count
            FROM audits
            ORDER BY datetime(started_at) DESC, id DESC
            """
        ).fetchall()
        # keep latest per file
        latest_by_file: dict[str, dict[str, Any]] = {}
        for r in rows:
            d = dict(r)
            latest_by_file.setdefault(str(d["file_name"]), d)

        incident_row = conn.execute("SELECT COUNT(*) AS c FROM incidents").fetchone()
        incident_count = int(incident_row["c"]) if incident_row else 0

        def total_for(column: str) -> int:
            return sum(int(v.get(column) or 0) for v in latest_by_file.values())

        return {
            "audit_count": len(rows),
            "dataset_count": len(latest_by_file),
            "total_records": total_for("total_records"),
            "info_count": total_for("info_count"),
            "warn_count": total_for("warn_count"),
            "error_count": total_for("error_count"),
            "incident_count": incident_count,
        }


def file_status_for_audit(audit: dict[str, Any], *, file_exists: bool,
                          current_size: int | None, current_mtime_ns: int | None) -> str:
    if not file_exists:
        return "Arquivo ausente"
    status = audit.get("status") or ""
    if status != "Concluída":
        return str(status)
    if current_size is not None and int(audit.get("size_bytes") or -1) != int(current_size):
        return "Arquivo alterado"
    if current_mtime_ns is not None and int(audit.get("mtime_ns") or -1) != int(current_mtime_ns):
        return "Arquivo alterado"
    return "Concluída"


def create_incident(*, audit_id: int, title: str, description: str = "",
                    occurred_at: str | None = None, affected_services: list[str] | str = "",
                    severity: str = "Média", status: str = "Aberto",
                    db_path: Path | str = DEFAULT_DB_PATH) -> int:
    if isinstance(affected_services, list):
        affected_services = ", ".join(str(s).strip() for s in affected_services if str(s).strip())
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO incidents (audit_id, title, description, occurred_at, affected_services, severity, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (int(audit_id), title.strip(), description or "", occurred_at,
             str(affected_services or "").strip(), severity, status, _now_iso()),
        )
        return int(cur.lastrowid)


def list_incidents(audit_id: int | None = None, db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        if audit_id is None:
            rows = conn.execute(
                """
                SELECT i.*, a.file_name,
                       (SELECT COUNT(*) FROM incident_evidences e WHERE e.incident_id = i.id) AS evidence_count
                  FROM incidents i
                  JOIN audits a ON a.id = i.audit_id
                 ORDER BY datetime(i.created_at) DESC, i.id DESC
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT i.*, a.file_name,
                       (SELECT COUNT(*) FROM incident_evidences e WHERE e.incident_id = i.id) AS evidence_count
                  FROM incidents i
                  JOIN audits a ON a.id = i.audit_id
                 WHERE i.audit_id = ?
                 ORDER BY datetime(i.created_at) DESC, i.id DESC
                """,
                (int(audit_id),),
            ).fetchall()
        return [dict(r) for r in rows]


def add_evidence(*, incident_id: int, audit_id: int, line_no: int | None = None,
                 file_offset: int | None = None, trace_id: str | None = None,
                 order_id: str | None = None, event: str | None = None,
                 timestamp_utc: str | None = None, service: str | None = None,
                 status_code: int | None = None, summary: str = "",
                 record_snapshot: dict[str, Any] | None = None,
                 db_path: Path | str = DEFAULT_DB_PATH) -> int:
    snapshot_json = json.dumps(record_snapshot, ensure_ascii=False, default=str) if record_snapshot is not None else None
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO incident_evidences (
                incident_id, audit_id, line_no, file_offset, trace_id, order_id, event,
                timestamp_utc, service, status_code, summary, record_snapshot_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (int(incident_id), int(audit_id), line_no, file_offset, trace_id, order_id, event,
             timestamp_utc, service, status_code, summary or "", snapshot_json, _now_iso()),
        )
        return int(cur.lastrowid)


def list_evidences(incident_id: int, db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM incident_evidences
             WHERE incident_id = ?
             ORDER BY id ASC
            """,
            (int(incident_id),),
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            raw = d.get("record_snapshot_json")
            if raw:
                try:
                    d["record_snapshot"] = json.loads(raw)
                except Exception:
                    d["record_snapshot"] = None
            else:
                d["record_snapshot"] = None
            result.append(d)
        return result


def count_incidents_by_file(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT a.file_name, COUNT(i.id) AS incident_count
              FROM audits a
              LEFT JOIN incidents i ON i.audit_id = a.id
             GROUP BY a.file_name
             ORDER BY a.file_name
            """
        ).fetchall()
        return [dict(r) for r in rows]
