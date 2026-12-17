"""Descoberta, indexação e leitura eficiente de arquivos JSONL.

A estratégia para arquivos grandes é construir um índice leve (uma vez por
versão do arquivo) contendo apenas os campos usados em estatísticas e filtros,
além do deslocamento em bytes de cada linha. A página visível é então lida
diretamente do arquivo por offset.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from utils.log_formatter import FORTALEZA_TZ, normalize_status, parse_timestamp, severity_key

INDEX_COLUMNS = [
    "offset", "line_no", "valid", "parse_error", "ts_utc", "local_date",
    "level", "service", "environment", "country", "method", "status",
    "event", "user_id", "order_id", "trace_id", "client_ip",
]

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "@timestamp", "time", "ts"),
    "level": ("level", "severity", "log_level"),
    "event": ("event", "event_name"),
    "service": ("service", "service_name"),
    "environment": ("environment", "env"),
    "host": ("host", "hostname"),
    "method": ("method", "http_method"),
    "route": ("route", "path", "url"),
    "status": ("status", "status_code"),
    "duration_ms": ("duration_ms", "duration"),
    "client_ip": ("client_ip", "ip", "remote_addr"),
    "country": ("country", "country_code"),
    "user_agent": ("user_agent", "userAgent"),
    "trace_id": ("trace_id", "traceId"),
    "span_id": ("span_id", "spanId"),
    "parent_span_id": ("parent_span_id", "parentSpanId"),
    "user_id": ("user_id", "userId"),
    "order_id": ("order_id", "orderId"),
    "order_value": ("order_value", "orderValue"),
    "dataset_id": ("dataset_id", "datasetId"),
}


@dataclass(frozen=True)
class LogFileInfo:
    path: Path
    name: str
    size: int
    mtime_ns: int
    modified_at: datetime


@dataclass(frozen=True)
class RawLogLine:
    offset: int
    raw: str
    record: dict[str, Any] | None
    error: str | None


def discover_log_files(folder: Path | str) -> list[LogFileInfo]:
    """Lista arquivos ``.jsonl`` da pasta, ordenados pelo nome."""
    directory = Path(folder)
    if not directory.is_dir():
        return []
    files: list[LogFileInfo] = []
    try:
        entries = list(directory.iterdir())
    except OSError:
        return []
    for entry in entries:
        try:
            if not entry.is_file() or entry.suffix.lower() != ".jsonl":
                continue
            stat = entry.stat()
        except OSError:
            continue
        files.append(LogFileInfo(
            path=entry,
            name=entry.name,
            size=stat.st_size,
            mtime_ns=stat.st_mtime_ns,
            modified_at=datetime.fromtimestamp(stat.st_mtime, tz=FORTALEZA_TZ),
        ))
    return sorted(files, key=lambda item: item.name.casefold())


def file_stamp(path: Path | str) -> tuple[int, int]:
    """Retorna ``(mtime_ns, tamanho)``; usado como chave de cache."""
    stt = os.stat(path)
    return (stt.st_mtime_ns, stt.st_size)


def get_field(record: dict[str, Any] | None, field: str, default: Any = None) -> Any:
    """Busca um campo pelo nome canônico, respeitando aliases comuns."""
    if not isinstance(record, dict):
        return default
    for key in FIELD_ALIASES.get(field, (field,)):
        if key in record:
            value = record.get(key)
            if value is None:
                continue
            if isinstance(value, str) and not value.strip():
                continue
            return value
    return default


def _decode_line(raw: str) -> tuple[dict[str, Any] | None, str | None]:
    text = raw.strip()
    if not text:
        return (None, "Linha vazia.")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return (None, f"JSON inválido: {exc.msg} (caractere {exc.pos}).")
    except (TypeError, ValueError) as exc:
        return (None, f"JSON inválido: {exc}.")
    if not isinstance(data, dict):
        return (None, "O conteúdo da linha não é um objeto JSON.")
    return (data, None)


def _as_text(value: Any, upper: bool = False) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        return text.upper() if upper else text
    text = str(value).strip()
    if not text:
        return None
    return text.upper() if upper else text


def _index_row(offset: int, line_no: int, valid: bool, parse_error: str | None, record: dict[str, Any] | None) -> tuple[Any, ...]:
    if not valid or record is None:
        return (offset, line_no, False, parse_error, None, None, None, None, None, None, None, None, None, None, None, None, None)

    timestamp = parse_timestamp(get_field(record, "timestamp"))
    return (
        offset,
        line_no,
        True,
        None,
        timestamp,
        timestamp.astimezone(FORTALEZA_TZ).date() if timestamp else None,
        severity_key(get_field(record, "level")),
        _as_text(get_field(record, "service")),
        _as_text(get_field(record, "environment")),
        _as_text(get_field(record, "country"), upper=True),
        _as_text(get_field(record, "method"), upper=True),
        normalize_status(get_field(record, "status")),
        _as_text(get_field(record, "event")),
        _as_text(get_field(record, "user_id")),
        _as_text(get_field(record, "order_id")),
        _as_text(get_field(record, "trace_id")),
        _as_text(get_field(record, "client_ip")),
    )


def build_log_index(path: Path | str, *, show_progress: bool = False) -> pd.DataFrame:
    """Lê o arquivo linha a linha e produz o índice usado pela aplicação.

    Linhas vazias são ignoradas. Linhas com JSON inválido são mantidas no índice
    como registros inválidos, para que possam ser exibidas com o erro e o texto
    original, sem interromper a análise do restante do arquivo.
    """
    file_path = Path(path)
    rows: list[tuple[Any, ...]] = []
    total_bytes = max(file_path.stat().st_size, 1)
    processed_bytes = 0

    with file_path.open("rb") as handle:
        line_no = 0
        while True:
            offset = handle.tell()
            raw_bytes = handle.readline()
            if not raw_bytes:
                break
            line_no += 1
            processed_bytes += len(raw_bytes)

            raw = raw_bytes.decode("utf-8-sig", errors="replace")
            if not raw.strip():
                continue

            record, error = _decode_line(raw)
            rows.append(_index_row(offset, line_no, error is None, error, record))

            if show_progress and line_no % 2000 == 0:
                st.progress(
                    min(processed_bytes / total_bytes, 1.0),
                    text=f"Indexando registros… linha {line_no:,}".replace(",", "."),
                )

    if show_progress:
        st.progress(1.0, text="Indexação concluída.")

    frame = pd.DataFrame.from_records(rows, columns=INDEX_COLUMNS)
    if frame.empty:
        frame = _empty_index()

    frame["valid"] = frame["valid"].astype("bool")
    frame["offset"] = pd.to_numeric(frame["offset"], errors="coerce").fillna(0).astype("int64")
    frame["line_no"] = pd.to_numeric(frame["line_no"], errors="coerce").fillna(0).astype("int64")
    frame["status"] = pd.to_numeric(frame["status"], errors="coerce").astype("Int64")
    frame["ts_utc"] = pd.to_datetime(frame["ts_utc"], utc=True, errors="coerce")
    frame["local_date"] = frame["ts_utc"].dt.tz_convert(FORTALEZA_TZ).dt.date

    for column in ("parse_error", "user_id", "order_id", "trace_id", "client_ip"):
        frame[column] = frame[column].astype("string")
    for column in ("level", "service", "environment", "country", "method", "event"):
        frame[column] = frame[column].astype("category")

    return frame


def _empty_index() -> pd.DataFrame:
    return pd.DataFrame({
        "offset": pd.Series(dtype="int64"),
        "line_no": pd.Series(dtype="int64"),
        "valid": pd.Series(dtype="bool"),
        "parse_error": pd.Series(dtype="string"),
        "ts_utc": pd.Series(dtype="datetime64[ns, UTC]"),
        "local_date": pd.Series(dtype="object"),
        "level": pd.Series(dtype="category"),
        "service": pd.Series(dtype="category"),
        "environment": pd.Series(dtype="category"),
        "country": pd.Series(dtype="category"),
        "method": pd.Series(dtype="category"),
        "status": pd.Series(dtype="Int64"),
        "event": pd.Series(dtype="category"),
        "user_id": pd.Series(dtype="string"),
        "order_id": pd.Series(dtype="string"),
        "trace_id": pd.Series(dtype="string"),
        "client_ip": pd.Series(dtype="string"),
    })[INDEX_COLUMNS]


@st.cache_data(show_spinner=False, max_entries=3)
def load_log_index(path: str, mtime_ns: int, size: int) -> pd.DataFrame:
    """Versão cacheada do índice.

    ``mtime_ns`` e ``size`` fazem parte da chave: se o arquivo for substituído,
    um novo índice é construído automaticamente.
    """
    return build_log_index(path)


def read_raw_lines(path: str, mtime_ns: int, offsets: tuple[int, ...]) -> tuple[RawLogLine, ...]:
    """Lê somente as linhas da página atual, usando os offsets do índice."""
    _ = mtime_ns
    lines: list[RawLogLine] = []
    try:
        with open(path, "rb") as handle:
            for offset in offsets:
                handle.seek(offset)
                raw = handle.readline().decode("utf-8-sig", errors="replace")
                record, error = _decode_line(raw)
                lines.append(RawLogLine(offset=offset, raw=raw, record=record, error=error))
    except OSError as exc:
        raise OSError(f"Não foi possível ler o arquivo: {exc}") from exc
    return tuple(lines)


def count_lines(path: Path | str) -> int:
    """Contagem rápida de linhas, usada apenas em diagnósticos/testes."""
    count = 0
    with open(path, "rb") as handle:
        for raw in handle:
            if raw.strip():
                count += 1
    return count
