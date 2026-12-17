"""Formatação e tradução dos campos presentes nos registros de log.

Este módulo concentra a conversão de timestamps, valores monetários, códigos de
país, códigos HTTP e identificadores usados na interface.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo

FORTALEZA_TZ = ZoneInfo("America/Fortaleza")
FORTALEZA_TZ_LABEL = "America/Fortaleza"

ENVIRONMENT_LABELS: dict[str, str] = {
    "production": "Produção",
    "prod": "Produção",
    "development": "Desenvolvimento",
    "dev": "Desenvolvimento",
    "staging": "Homologação",
    "stage": "Homologação",
    "homolog": "Homologação",
    "homologation": "Homologação",
    "testing": "Teste",
    "test": "Teste",
}

SEVERITY_STYLES: dict[str, dict[str, str]] = {
    "INFO": {"icon": "🔵", "kind": "info", "label": "INFO"},
    "WARN": {"icon": "🟡", "kind": "warn", "label": "WARN"},
    "ERROR": {"icon": "🔴", "kind": "error", "label": "ERROR"},
    "DEBUG": {"icon": "⚪", "kind": "neutral", "label": "DEBUG"},
    "TRACE": {"icon": "⚪", "kind": "neutral", "label": "TRACE"},
    "CRITICAL": {"icon": "🔴", "kind": "error", "label": "CRITICAL"},
    "FATAL": {"icon": "🔴", "kind": "error", "label": "FATAL"},
}

EVENT_DESCRIPTIONS = {
    "http_request": "Requisição HTTP recebida",
    "http_response": "Resposta HTTP enviada",
    "http_request_completed": "Requisição HTTP concluída",
    "http_request_failed": "Requisição HTTP com falha",
    "order_created": "Pedido criado",
    "order_cancelled": "Pedido cancelado",
    "order_paid": "Pedido pago",
    "order_payment_failed": "Falha no pagamento do pedido",
    "purchase_completed": "Compra concluída",
    "purchase_failed": "Falha na compra",
    "checkout_started": "Checkout iniciado",
    "checkout_received": "Checkout recebido",
    "checkout_completed": "Checkout concluído",
    "checkout_failed": "Falha no checkout",
    "payment_approved": "Pagamento aprovado",
    "payment_declined": "Pagamento recusado",
    "payment_failed": "Falha no pagamento",
    "user_login": "Login de usuário",
    "user_login_failed": "Falha de login do usuário",
    "authentication_failed": "Falha de autenticação",
    "login_failed": "Falha de login",
    "user_logout": "Logout de usuário",
    "user_created": "Usuário criado",
    "cart_updated": "Carrinho atualizado",
    "inventory_reserved": "Estoque reservado",
    "inventory_released": "Estoque liberado",
}

HTTP_STATUSES = {
    100: ("Continue", "Continuar"),
    101: ("Switching Protocols", "Troca de protocolo"),
    102: ("Processing", "Processando"),
    200: ("OK", "Sucesso"),
    201: ("Created", "Criado"),
    202: ("Accepted", "Aceito"),
    204: ("No Content", "Sem conteúdo"),
    301: ("Moved Permanently", "Movido permanentemente"),
    302: ("Found", "Encontrado"),
    304: ("Not Modified", "Não modificado"),
    400: ("Bad Request", "Requisição inválida"),
    401: ("Unauthorized", "Não autorizado"),
    403: ("Forbidden", "Proibido"),
    404: ("Not Found", "Não encontrado"),
    405: ("Method Not Allowed", "Método não permitido"),
    408: ("Request Timeout", "Tempo de requisição excedido"),
    409: ("Conflict", "Conflito"),
    422: ("Unprocessable Entity", "Entidade não processável"),
    429: ("Too Many Requests", "Muitas requisições"),
    500: ("Internal Server Error", "Erro interno do servidor"),
    502: ("Bad Gateway", "Gateway inválido"),
    503: ("Service Unavailable", "Serviço indisponível"),
    504: ("Gateway Timeout", "Tempo do gateway excedido"),
}

_HTTP_CLASS_DESCRIPTIONS = {
    1: "Resposta informativa",
    2: "Sucesso",
    3: "Redirecionamento",
    4: "Erro do cliente",
    5: "Erro do servidor",
}

KNOWN_FIELDS = frozenset({
    "timestamp", "@timestamp", "time", "ts", "level", "severity", "log_level",
    "event", "event_name", "service", "service_name", "environment", "env",
    "host", "hostname", "method", "http_method", "route", "path", "url",
    "status", "status_code", "duration_ms", "duration", "client_ip", "ip",
    "remote_addr", "country", "country_code", "user_agent", "userAgent",
    "trace_id", "traceId", "span_id", "spanId", "parent_span_id", "parentSpanId",
    "user_id", "userId", "order_id", "orderId", "order_value", "orderValue",
    "dataset_id", "datasetId", "message", "msg",
})

_EXTRA_DATETIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y",
)

_EPOCH_THRESHOLD_SECONDS = 100000000000.0


def parse_timestamp(value: Any) -> datetime | None:
    """Converte timestamps ISO 8601, epoch (s/ms) ou formatos comuns em UTC."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float, Decimal)):
        try:
            num = float(value)
        except Exception:
            return None
        if math.isnan(num) or math.isinf(num):
            return None
        # epoch ms heuristic
        if abs(num) > _EPOCH_THRESHOLD_SECONDS:
            num = num / 1000.0
        try:
            dt = datetime.fromtimestamp(num, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        # numeric string
        if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
            try:
                return parse_timestamp(float(text))
            except Exception:
                return None
        # ISO 8601 with Z
        iso = text
        if iso.endswith(("Z", "z")):
            iso = iso[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            dt = None
            for fmt in _EXTRA_DATETIME_FORMATS:
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            if dt is None:
                return None
    else:
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_datetime(value: Any, tz: ZoneInfo = FORTALEZA_TZ) -> str | None:
    """Retorna ``DD/MM/YYYY HH:mm:ss`` no fuso informado (Fortaleza por padrão)."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = parse_timestamp(value)
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).strftime("%d/%m/%Y %H:%M:%S")


def format_utc(value: Any) -> str | None:
    """Retorna o timestamp original em UTC, útil como informação secundária."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = parse_timestamp(value)
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def severity_key(value: Any) -> str | None:
    """Normaliza a severidade para uso em índices e filtros."""
    text = display_text(value)
    if not text:
        return None
    key = text.strip().upper()
    if key == "WARNING":
        return "WARN"
    return key or None


def severity_info(value: Any) -> dict[str, str]:
    key = severity_key(value)
    if key and key in SEVERITY_STYLES:
        return dict(SEVERITY_STYLES[key])
    return {"icon": "⚪", "kind": "neutral", "label": key or "NÃO INFORMADO"}


def environment_label(value: Any) -> str | None:
    text = display_text(value)
    if text is None:
        return None
    key = text.strip().lower()
    return ENVIRONMENT_LABELS.get(key, text)


def event_description(value: Any) -> str | None:
    """Traduz eventos conhecidos e humaniza identificadores desconhecidos."""
    text = display_text(value)
    if not text:
        return None
    key = text.strip().lower()
    if key in EVENT_DESCRIPTIONS:
        return EVENT_DESCRIPTIONS[key]
    # humanize unknown
    human = re.sub(r"[._\-]+", " ", key).strip()
    if not human:
        return text
    return human[:1].upper() + human[1:]


@lru_cache(maxsize=8)
def _territories_pt_br() -> dict[str, str]:
    try:
        from babel import Locale
        loc = Locale.parse("pt_BR")
        return dict(loc.territories)
    except Exception:
        # minimal fallback for common codes in this dataset
        return {
            "BR": "Brasil", "US": "Estados Unidos", "AR": "Argentina",
            "CL": "Chile", "CO": "Colômbia", "MX": "México", "PE": "Peru",
            "PT": "Portugal", "UY": "Uruguai", "PY": "Paraguai",
            "BO": "Bolívia", "EC": "Equador", "VE": "Venezuela",
            "ZZ": "Desconhecido",
        }


def country_name(value: Any) -> str | None:
    """Converte um código ISO 3166-1 alfa-2 no nome em português."""
    text = display_text(value)
    if not text:
        return None
    code = text.strip().upper()
    if len(code) != 2:
        return text
    if code == "ZZ":
        return _territories_pt_br().get("ZZ", "Desconhecido")
    return _territories_pt_br().get(code, code)


def country_label(value: Any) -> str | None:
    """Retorna ``Brasil (BR)``; mantém o código original sempre visível."""
    text = display_text(value)
    if not text:
        return None
    code = text.strip().upper()
    if len(code) != 2:
        return text
    name = _territories_pt_br().get(code)
    if not name:
        return code
    return f"{name} ({code})"


def normalize_status(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(float(text))
        except (TypeError, ValueError):
            return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def status_info(value: Any) -> dict[str, Any] | None:
    code = normalize_status(value)
    if code is None:
        return None
    if code in HTTP_STATUSES:
        name, description = HTTP_STATUSES[code]
    else:
        name = "Não catalogado"
        # class description
        cls = code // 100
        description = _HTTP_CLASS_DESCRIPTIONS.get(cls, "Código não catalogado")
    if 200 <= code < 300:
        kind = "success"
    elif 400 <= code < 500:
        kind = "warn"
    elif 500 <= code < 600:
        kind = "error"
    elif 100 <= code < 400:
        kind = "info"
    else:
        kind = "neutral"
    return {"code": code, "name": name, "description": description, "kind": kind}


def status_label(value: Any) -> str | None:
    info = status_info(value)
    if not info:
        return None
    return f"{info['code']} — {info['name']} ({info['description']})"


def method_kind(method: Any) -> str:
    m = (display_text(method) or "").strip().upper()
    mapping = {
        "GET": "info",
        "HEAD": "info",
        "OPTIONS": "info",
        "POST": "success",
        "PUT": "warn",
        "PATCH": "warn",
        "DELETE": "error",
    }
    return mapping.get(m, "neutral")


def format_number_br(value: Any, decimals: int = 2) -> str | None:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(num) or math.isinf(num):
        return None
    formatted = f"{num:,.{decimals}f}"
    # swap separators: 1,234.56 -> 1.234,56
    formatted = formatted.replace(",", "\x00").replace(".", ",").replace("\x00", ".")
    return formatted


def parse_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        return Decimal(str(value))
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        # handle parentheses negatives
        negative = False
        if text.startswith("(") and text.endswith(")"):
            negative = True
            text = text[1:-1].strip()
        # remove currency and spaces
        lowered = text.lower()
        if lowered.startswith("r$"):
            text = text[2:].strip()
        text = text.replace(" ", "").replace("\xa0", "")
        if not text:
            return None
        # detect BR/US format
        if "," in text and "." in text:
            # last separator is decimal
            if text.rfind(",") > text.rfind("."):
                # BR: 1.234,56
                text = text.replace(".", "").replace(",", ".")
            else:
                # US: 1,234.56
                text = text.replace(",", "")
        elif "," in text:
            # assume BR decimal
            text = text.replace(".", "").replace(",", ".")
        try:
            dec = Decimal(text)
        except (InvalidOperation, ValueError):
            return None
        if negative:
            dec = -dec
        return dec if dec.is_finite() else None
    return None


def format_brl(value: Any) -> str | None:
    """Formata um valor como moeda brasileira: ``R$ 1.234,56``."""
    dec = parse_decimal(value)
    if dec is None:
        return None
    q = dec.quantize(Decimal("0.01"))
    sign = "-" if q < 0 else ""
    num = format_number_br(abs(q), 2)
    if num is None:
        return None
    return f"{sign}R$ {num}"


def format_duration(value: Any) -> str | None:
    """Formata duração em ms e, a partir de 1 s, também em segundos."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(num) or math.isinf(num):
        return None
    ms = format_number_br(num, 0 if abs(num) >= 10 else 2)
    if ms is None:
        return None
    if abs(num) >= 1000:
        sec = format_number_br(num / 1000.0, 2)
        return f"{ms} ms ({sec} s)"
    return f"{ms} ms"


def format_bytes(size: Any) -> str:
    try:
        num = float(size)
    except (TypeError, ValueError):
        return "—"
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num)
    idx = 0
    while abs(val) >= 1024 and idx < len(units) - 1:
        val = val / 1024.0
        idx += 1
    if idx == 0:
        decimals = 0
    else:
        decimals = 1 if abs(val) >= 10 else 2
    n = format_number_br(val, decimals)
    if n is None:
        return "—"
    return f"{n} {units[idx]}"


def display_text(value: Any) -> str | None:
    """Converte qualquer valor em texto legível, sem criar conteúdo inexistente."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        return text if text else None
    if isinstance(value, bool):
        return "Sim" if value else "Não"
    if isinstance(value, (dict, list, tuple)):
        try:
            return json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        if value.is_integer():
            return str(int(value))
        return str(value)
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    return text if text else None


def humanize_field_name(name: Any) -> str:
    text = display_text(name) or ""
    text = re.sub(r"[._\-]+", " ", text).strip()
    return text.upper() if text else ""
