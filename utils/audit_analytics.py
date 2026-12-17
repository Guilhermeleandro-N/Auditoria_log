"""Cálculos de auditoria sobre o índice de logs.

As métricas usam apenas dados reais do arquivo selecionado. Regras principais:
- Taxa de erro HTTP: erros / requisições HTTP consideradas. "Consideradas" são
  linhas válidas com `status` numérico; "erros" são status >= 400 (4xx/5xx).
- Latência: usa `duration_ms` numérico > 0 quando aplicável. Os eventos
  `checkout_received` e `checkout_started` possuem duração 0 por definição do
  dataset e são excluídos das métricas de latência.
- Receita: soma `order_value` de eventos `purchase_completed`, deduplicando por
  `order_id` (um pedido conta uma vez). Valores ausentes/inválidos não entram.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pandas as pd

from utils.log_formatter import FORTALEZA_TZ, parse_decimal

EXCLUDED_LATENCY_EVENTS = {"checkout_started", "checkout_received"}
AUTH_FAILURE_EVENTS = {"user_login_failed", "authentication_failed", "login_failed"}
AUTH_FAILURE_STATUSES = {401, 403}


@dataclass(frozen=True)
class ErrorRateResult:
    considered: int
    errors: int
    client_errors: int
    server_errors: int
    rate: float

    @property
    def rate_pct(self) -> float:
        return self.rate * 100


def _valid_rows(index: pd.DataFrame) -> pd.DataFrame:
    if index is None or index.empty:
        return index.iloc[0:0].copy() if index is not None else pd.DataFrame()
    return index[index["valid"] == True].copy()  # noqa: E712


def _http_rows(index: pd.DataFrame) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return valid
    return valid[valid["status"].notna()].copy()


def compute_overview(index: pd.DataFrame) -> dict[str, Any]:
    valid = _valid_rows(index)
    total = len(index) if index is not None else 0
    if valid.empty:
        return {
            "total": total,
            "info": 0,
            "warn": 0,
            "error": 0,
            "services": 0,
            "users": 0,
            "invalid": int((~index["valid"]).sum()) if index is not None and "valid" in index.columns else 0,
        }
    levels = valid["level"].astype("string")
    return {
        "total": total,
        "info": int((levels == "INFO").sum()),
        "warn": int((levels == "WARN").sum()),
        "error": int((levels == "ERROR").sum()),
        "services": int(valid["service"].dropna().nunique()),
        "users": int(valid["user_id"].dropna().nunique()) if "user_id" in valid.columns else 0,
        "invalid": int((index["valid"] == False).sum()) if "valid" in index.columns else 0,  # noqa: E712
    }


def events_by_service(index: pd.DataFrame) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return pd.DataFrame(columns=["service", "count"])
    svc = valid["service"].astype("string").fillna("(sem serviço)")
    out = svc.value_counts(dropna=False).reset_index()
    out.columns = ["service", "count"]
    return out.sort_values("count", ascending=False)


def events_by_status(index: pd.DataFrame) -> pd.DataFrame:
    rows = _http_rows(index)
    if rows.empty:
        return pd.DataFrame(columns=["status", "count"])
    out = rows["status"].astype("Int64").value_counts(dropna=False).reset_index()
    out.columns = ["status", "count"]
    return out.sort_values("count", ascending=False)


def severity_distribution(index: pd.DataFrame) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return pd.DataFrame({"level": ["INFO", "WARN", "ERROR"], "count": [0, 0, 0]})
    counts = valid["level"].astype("string").value_counts(dropna=True)
    rows = []
    for level in ("INFO", "WARN", "ERROR"):
        rows.append({"level": level, "count": int(counts.get(level, 0))})
    # include others if present
    for level, count in counts.items():
        if str(level) not in ("INFO", "WARN", "ERROR"):
            rows.append({"level": str(level), "count": int(count)})
    return pd.DataFrame(rows)


def events_over_time(index: pd.DataFrame, freq: str = "h") -> pd.DataFrame:
    valid = _valid_rows(index)
    valid = valid[valid["ts_utc"].notna()].copy() if not valid.empty else valid
    if valid.empty:
        return pd.DataFrame(columns=["period", "count"])
    period = valid["ts_utc"].dt.tz_convert(FORTALEZA_TZ).dt.floor(freq)
    out = period.value_counts().sort_index().reset_index()
    out.columns = ["period", "count"]
    return out


def compute_error_rate(index: pd.DataFrame) -> ErrorRateResult:
    rows = _http_rows(index)
    if rows.empty:
        return ErrorRateResult(considered=0, errors=0, client_errors=0, server_errors=0, rate=0.0)
    status = rows["status"].astype("Int64")
    considered = int(len(rows))
    client_errors = int(((status >= 400) & (status < 500)).sum())
    server_errors = int((status >= 500).sum())
    errors = int((status >= 400).sum())
    rate = (errors / considered) if considered else 0.0
    return ErrorRateResult(considered=considered, errors=errors, client_errors=client_errors, server_errors=server_errors, rate=rate)


def error_rate_by_service(index: pd.DataFrame) -> pd.DataFrame:
    rows = _http_rows(index)
    if rows.empty:
        return pd.DataFrame(columns=["service", "considered", "errors", "error_rate"])
    svc = rows["service"].astype("string").fillna("(sem serviço)")
    out_rows = []
    for service, grp in rows.assign(_svc=svc).groupby("_svc", dropna=False):
        stt = grp["status"].astype("Int64")
        considered = int(len(grp))
        errors = int((stt >= 400).sum())
        out_rows.append({
            "service": str(service),
            "considered": considered,
            "errors": errors,
            "error_rate": (errors / considered) if considered else 0.0,
        })
    out = pd.DataFrame(out_rows)
    return out.sort_values(["error_rate", "errors"], ascending=[False, False])


def error_periods(index: pd.DataFrame, freq: str = "h") -> pd.DataFrame:
    rows = _http_rows(index)
    rows = rows[rows["ts_utc"].notna()].copy() if not rows.empty else rows
    if rows.empty:
        return pd.DataFrame(columns=["period", "considered", "errors", "error_rate"])
    rows = rows.copy()
    rows["period"] = rows["ts_utc"].dt.tz_convert(FORTALEZA_TZ).dt.floor(freq)
    out_rows = []
    for period, grp in rows.groupby("period"):
        stt = grp["status"].astype("Int64")
        considered = int(len(grp))
        errors = int((stt >= 400).sum())
        out_rows.append({
            "period": period,
            "considered": considered,
            "errors": errors,
            "error_rate": (errors / considered) if considered else 0.0,
        })
    out = pd.DataFrame(out_rows)
    return out.sort_values(["error_rate", "errors"], ascending=[False, False])


def top_error_services(index: pd.DataFrame, top_n: int = 10) -> pd.DataFrame:
    return error_rate_by_service(index).head(top_n)


def _latency_frame(index: pd.DataFrame, duration_by_offset: dict[int, Any] | None = None) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return valid.assign(duration_ms=pd.Series(dtype="float64"))
    frame = valid.copy()
    if duration_by_offset is not None:
        frame["duration_ms"] = frame["offset"].map(duration_by_offset)
    elif "duration_ms" not in frame.columns:
        frame["duration_ms"] = pd.NA
    frame["duration_ms"] = pd.to_numeric(frame["duration_ms"], errors="coerce")
    frame = frame[frame["duration_ms"].notna()].copy()
    if frame.empty:
        return frame
    # exclude events with defined zero duration
    evt = frame["event"].astype("string")
    frame = frame[~evt.isin(list(EXCLUDED_LATENCY_EVENTS))].copy()
    # keep only positive/zero? spec says duration 0 for those events excluded; keep >=0 otherwise
    frame = frame[frame["duration_ms"] >= 0].copy()
    return frame


def latency_by_service(index: pd.DataFrame, duration_by_offset: dict[int, Any]) -> pd.DataFrame:
    frame = _latency_frame(index, duration_by_offset)
    if frame.empty:
        return pd.DataFrame(columns=["service", "count", "p50", "p95", "p99", "avg", "max"])
    svc = frame["service"].astype("string").fillna("(sem serviço)")
    out_rows = []
    for service, grp in frame.assign(_svc=svc).groupby("_svc", dropna=False):
        vals = pd.to_numeric(grp["duration_ms"], errors="coerce").dropna()
        if vals.empty:
            continue
        out_rows.append({
            "service": str(service),
            "count": int(len(vals)),
            "p50": float(vals.quantile(0.50)),
            "p95": float(vals.quantile(0.95)),
            "p99": float(vals.quantile(0.99)),
            "avg": float(vals.mean()),
            "max": float(vals.max()),
        })
    out = pd.DataFrame(out_rows)
    if out.empty:
        return pd.DataFrame(columns=["service", "count", "p50", "p95", "p99", "avg", "max"])
    return out.sort_values(["p95", "p99"], ascending=[False, False])


def latency_over_time(index: pd.DataFrame, duration_by_offset: dict[int, Any], freq: str = "h") -> pd.DataFrame:
    frame = _latency_frame(index, duration_by_offset)
    frame = frame[frame["ts_utc"].notna()].copy() if not frame.empty else frame
    if frame.empty:
        return pd.DataFrame(columns=["period", "count", "p50", "p95", "p99"])
    frame = frame.copy()
    frame["period"] = frame["ts_utc"].dt.tz_convert(FORTALEZA_TZ).dt.floor(freq)
    out_rows = []
    for period, grp in frame.groupby("period"):
        vals = pd.to_numeric(grp["duration_ms"], errors="coerce").dropna()
        if vals.empty:
            continue
        out_rows.append({
            "period": period,
            "count": int(len(vals)),
            "p50": float(vals.quantile(0.50)),
            "p95": float(vals.quantile(0.95)),
            "p99": float(vals.quantile(0.99)),
        })
    out = pd.DataFrame(out_rows)
    if out.empty:
        return pd.DataFrame(columns=["period", "count", "p50", "p95", "p99"])
    return out.sort_values("period")


def latency_degradation_periods(index: pd.DataFrame, duration_by_offset: dict[int, Any], *, freq: str = "h",
                                p95_threshold_ms: float = 1000.0, min_samples: int = 10) -> pd.DataFrame:
    out = latency_over_time(index, duration_by_offset, freq=freq)
    if out.empty:
        out["is_degraded"] = pd.Series(dtype="bool")
        return out
    out = out.copy()
    out["is_degraded"] = (out["count"] >= int(min_samples)) & (out["p95"] >= float(p95_threshold_ms))
    return out


def degraded_services(index: pd.DataFrame, duration_by_offset: dict[int, Any], *, p95_threshold_ms: float = 1000.0,
                      min_samples: int = 10) -> pd.DataFrame:
    out = latency_by_service(index, duration_by_offset)
    if out.empty:
        out["is_degraded"] = pd.Series(dtype="bool")
        return out
    out = out.copy()
    out["is_degraded"] = (out["count"] >= int(min_samples)) & (out["p95"] >= float(p95_threshold_ms))
    return out


def trace_timeline(index: pd.DataFrame, trace_id: str) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return valid
    needle = str(trace_id or "").strip()
    if not needle:
        return valid.iloc[0:0].copy()
    mask = valid["trace_id"].astype("string").str.strip() == needle
    out = valid.loc[mask].copy()
    if out.empty:
        # fallback contains for partial? prefer exact; but keep helpful
        mask = valid["trace_id"].astype("string").str.contains(needle, case=False, na=False, regex=False)
        out = valid.loc[mask].copy()
    if out.empty:
        return out
    return out.sort_values(["ts_utc", "line_no"], ascending=[True, True], na_position="last")


def auth_failure_rows(index: pd.DataFrame) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return valid
    event = valid["event"].astype("string").str.lower()
    status = valid["status"]
    mask = event.isin(list(AUTH_FAILURE_EVENTS)) | status.isin(list(AUTH_FAILURE_STATUSES))
    # keep only likely auth-related when status-based: 401/403 are authz/authn signals; include them.
    return valid.loc[mask].copy()


def auth_failures_by_ip(index: pd.DataFrame) -> pd.DataFrame:
    rows = auth_failure_rows(index)
    if rows.empty:
        return pd.DataFrame(columns=["client_ip", "count", "last_seen"])
    ip = rows["client_ip"].astype("string").fillna("(sem IP)")
    out_rows = []
    for client_ip, grp in rows.assign(_ip=ip).groupby("_ip", dropna=False):
        out_rows.append({
            "client_ip": str(client_ip),
            "count": int(len(grp)),
            "last_seen": grp["ts_utc"].max(),
        })
    out = pd.DataFrame(out_rows)
    return out.sort_values(["count", "last_seen"], ascending=[False, False])


def requests_by_ip(index: pd.DataFrame, client_ip: str) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return valid
    needle = str(client_ip or "").strip()
    if not needle:
        return valid.iloc[0:0].copy()
    mask = valid["client_ip"].astype("string").str.strip() == needle
    out = valid.loc[mask].copy()
    if out.empty:
        return out
    return out.sort_values(["ts_utc", "line_no"], ascending=[True, True], na_position="last")


def requests_by_route(index: pd.DataFrame, route: str) -> pd.DataFrame:
    valid = _valid_rows(index)
    if valid.empty:
        return valid
    needle = str(route or "").strip()
    if not needle:
        return valid.iloc[0:0].copy()
    if "route" not in valid.columns:
        # route not in index; cannot filter
        return valid.iloc[0:0].copy()
    mask = valid["route"].astype("string").str.contains(needle, case=False, na=False, regex=False)
    out = valid.loc[mask].copy()
    if out.empty:
        return out
    return out.sort_values(["ts_utc", "line_no"], ascending=[True, True], na_position="last")


def suspicious_auth_patterns(index: pd.DataFrame, *, min_failures: int = 5) -> pd.DataFrame:
    out = auth_failures_by_ip(index)
    if out.empty:
        out["flagged"] = pd.Series(dtype="bool")
        return out
    out = out.copy()
    out["flagged"] = out["count"] >= int(min_failures)
    return out


def compute_revenue(index: pd.DataFrame, records_by_offset: dict[int, dict[str, Any]]) -> dict[str, Any]:
    """Calcula receita de purchase_completed deduplicando por order_id."""
    valid = _valid_rows(index)
    if valid.empty:
        return {"purchase_events": 0, "unique_orders": 0, "duplicate_events": 0, "missing_order_id": 0, "missing_value": 0, "total_revenue": 0.0}
    evt = valid["event"].astype("string")
    purchases = valid[evt == "purchase_completed"].copy()
    if purchases.empty:
        return {"purchase_events": 0, "unique_orders": 0, "duplicate_events": 0, "missing_order_id": 0, "missing_value": 0, "total_revenue": 0.0}

    seen: set[str] = set()
    total = 0.0
    unique_orders = 0
    duplicate_events = 0
    missing_order_id = 0
    missing_value = 0

    for offset in purchases["offset"].astype(int).tolist():
        rec = records_by_offset.get(int(offset), {})
        raw_order = rec.get("order_id")
        order_id = str(raw_order).strip() if raw_order is not None else ""
        if not order_id:
            missing_order_id += 1
            # still count as a purchase event but cannot dedupe reliably; treat as unique by offset
            order_key = f"__no_order__:{offset}"
        else:
            order_key = order_id
        if order_key in seen:
            duplicate_events += 1
            continue
        seen.add(order_key)
        unique_orders += 1
        dec = parse_decimal(rec.get("order_value"))
        if dec is None:
            missing_value += 1
            continue
        total += float(dec)

    return {
        "purchase_events": int(len(purchases)),
        "unique_orders": unique_orders,
        "duplicate_events": duplicate_events,
        "missing_order_id": missing_order_id,
        "missing_value": missing_value,
        "total_revenue": float(total),
    }


def load_records_for_offsets(raw_lines: list[Any]) -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    for item in raw_lines:
        rec = getattr(item, "record", None)
        if isinstance(rec, dict):
            off = getattr(item, "offset", None)
            if off is not None:
                out[int(off)] = rec
    return out
