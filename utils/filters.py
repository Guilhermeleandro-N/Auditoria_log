"""Filtros combináveis e pesquisas sobre o índice dos logs."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

import pandas as pd


@dataclass
class Filters:
    levels: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    environments: list[str] = field(default_factory=list)
    countries: list[str] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)
    statuses: list[int] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    date_from: date | None = None
    date_to: date | None = None
    user_id: str = ""
    order_id: str = ""
    trace_id: str = ""
    client_ip: str = ""

    @property
    def active_count(self) -> int:
        count = sum(bool(values) for values in (
            self.levels, self.services, self.environments, self.countries,
            self.methods, self.statuses, self.events,
        ))
        if self.date_from or self.date_to:
            count += 1
        count += sum(1 for text in (self.user_id, self.order_id, self.trace_id, self.client_ip) if str(text).strip())
        return count

    @property
    def is_empty(self) -> bool:
        return self.active_count == 0

    def normalized_dates(self) -> tuple[date | None, date | None]:
        start = self.date_from
        end = self.date_to
        if start and end and start > end:
            return (end, start)
        return (start, end)


def filter_signature(filters: Filters) -> tuple:
    """Assinatura estável usada para voltar à primeira página quando filtros mudam."""
    return (
        tuple(sorted(filters.levels)),
        tuple(sorted(filters.services)),
        tuple(sorted(filters.environments)),
        tuple(sorted(filters.countries)),
        tuple(sorted(filters.methods)),
        tuple(sorted(filters.statuses)),
        tuple(sorted(filters.events)),
        filters.date_from.isoformat() if filters.date_from else None,
        filters.date_to.isoformat() if filters.date_to else None,
        filters.user_id.strip(),
        filters.order_id.strip(),
        filters.trace_id.strip(),
        filters.client_ip.strip(),
    )


def _text_mask(series: pd.Series, term: str) -> pd.Series:
    needle = term.strip()
    if not needle:
        return pd.Series(True, index=series.index)
    return series.astype("string").str.contains(needle, case=False, na=False, regex=False)


def apply_filters(frame: pd.DataFrame, filters: Filters) -> pd.DataFrame:
    """Aplica todos os critérios simultaneamente e preserva a ordem do arquivo."""
    if frame.empty:
        return frame
    mask = pd.Series(True, index=frame.index)

    if filters.levels:
        mask &= frame["level"].isin(filters.levels)
    if filters.services:
        mask &= frame["service"].isin(filters.services)
    if filters.environments:
        mask &= frame["environment"].isin(filters.environments)
    if filters.countries:
        mask &= frame["country"].isin(filters.countries)
    if filters.methods:
        mask &= frame["method"].isin(filters.methods)
    if filters.statuses:
        mask &= frame["status"].isin(filters.statuses)
    if filters.events:
        mask &= frame["event"].isin(filters.events)

    date_from, date_to = filters.normalized_dates()
    if date_from:
        mask &= frame["local_date"] >= date_from
    if date_to:
        mask &= frame["local_date"] <= date_to

    if filters.user_id.strip():
        mask &= _text_mask(frame["user_id"], filters.user_id)
    if filters.order_id.strip():
        mask &= _text_mask(frame["order_id"], filters.order_id)
    if filters.trace_id.strip():
        mask &= _text_mask(frame["trace_id"], filters.trace_id)
    if filters.client_ip.strip():
        mask &= _text_mask(frame["client_ip"], filters.client_ip)

    return frame.loc[mask]


def unique_text_values(frame: pd.DataFrame, column: str) -> list[str]:
    if frame.empty or column not in frame.columns:
        return []
    values = frame[column].dropna().astype(str).unique().tolist()
    return sorted(values, key=lambda x: x.casefold())


def unique_status_values(frame: pd.DataFrame) -> list[int]:
    if frame.empty or "status" not in frame.columns:
        return []
    values = frame["status"].dropna().unique()
    return sorted(int(v) for v in values)
