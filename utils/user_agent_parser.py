"""Interpretação de User Agents (navegadores, sistemas e dispositivos).

Usa a biblioteca ``user-agents`` para casos tradicionais e reconhece também
tokens de aplicativos próprios no formato ``App-iOS/1.2.3``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

try:
    from user_agents import parse as parse_ua
except Exception:  # pragma: no cover
    parse_ua = None

_CUSTOM_APP_RE = re.compile(
    r"(?P<name>[A-Za-z][\w.]*(?:[ ._-][\w.]+)*?)-(?P<platform>iOS|Android|iPhone|iPad|Windows|macOS|MacOS|Linux|Web)/(?P<version>\d+(?:[._]\d+)*)"
)
_CUSTOM_APP_PAREN_RE = re.compile(
    r"^(?P<name>[A-Za-z][\w.]*(?:[ ._-][\w.]+)*?)/(?P<version>\d+(?:[._]\d+)*)\s*\((?P<platform>iOS|Android)[^)]*\)",
    re.IGNORECASE,
)

_PLATFORM_LABELS = {
    "ios": "iOS",
    "iphone": "iOS",
    "ipad": "iPadOS",
    "android": "Android",
    "windows": "Windows",
    "macos": "macOS",
    "linux": "Linux",
    "web": "Web",
}
_OS_LABELS = {
    "ios": "iOS",
    "mac os x": "macOS",
    "macos": "macOS",
    "windows": "Windows",
    "android": "Android",
    "linux": "Linux",
    "ubuntu": "Ubuntu",
    "chrome os": "ChromeOS",
    "chromeos": "ChromeOS",
}
_BROWSER_LABELS = {
    "mobile safari": "Safari",
    "safari": "Safari",
    "mobile chrome": "Chrome",
    "chrome": "Chrome",
    "chrome mobile ios": "Chrome",
    "firefox": "Firefox",
    "mobile firefox": "Firefox",
    "edge": "Edge",
    "opera": "Opera",
    "opera mini": "Opera Mini",
    "samsung internet": "Samsung Internet",
}
_DEVICE_LABELS = {
    "smartphone": "Smartphone",
    "tablet": "Tablet",
    "desktop": "Desktop",
    "bot": "Bot",
    "unknown": "Desconhecido",
}


@dataclass(frozen=True)
class UserAgentInfo:
    raw: str
    kind: str
    name: str | None
    version: str | None
    os_name: str | None
    os_version: str | None
    device_type: str | None

    @property
    def os_label(self) -> str | None:
        if not self.os_name:
            return None
        if self.os_version:
            return f"{self.os_name} {self.os_version}"
        return self.os_name

    @property
    def device_label(self) -> str | None:
        return _DEVICE_LABELS.get((self.device_type or "").lower(), self.device_type)

    @property
    def client_label(self) -> str | None:
        name = self.name
        if not name:
            return None
        if self.kind == "app":
            return name
        if self.kind == "bot":
            return name
        return name


def _clean_version(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    text = text.replace("_", ".")
    text = re.sub(r"\.{2,}", ".", text)
    return text.strip(".") or None


def _normalize_os(family: Any, version: Any) -> tuple[str | None, str | None]:
    fam = str(family).strip() if family is not None else ""
    if not fam:
        return (None, None)
    key = fam.lower()
    name = _OS_LABELS.get(key, fam)
    ver = _clean_version(version)
    return (name, ver)


def _normalize_browser(family: Any, version: Any) -> tuple[str | None, str | None]:
    fam = str(family).strip() if family is not None else ""
    if not fam:
        return (None, None)
    ver = _clean_version(version)
    name = _BROWSER_LABELS.get(fam.lower(), fam)
    return (name, ver)


def _custom_app_info(raw: str) -> UserAgentInfo | None:
    match = _CUSTOM_APP_RE.search(raw) or _CUSTOM_APP_PAREN_RE.search(raw)
    if not match:
        return None
    name = match.group("name").strip()
    platform = match.group("platform")
    plat_key = platform.lower()
    os_name = _PLATFORM_LABELS.get(plat_key, platform)
    os_version = None
    device_type = "smartphone"
    if plat_key == "ipad":
        device_type = "tablet"
        os_name = "iPadOS"
    elif plat_key == "iphone":
        device_type = "smartphone"
        os_name = "iOS"
    elif plat_key in ("web", "windows", "macos", "linux"):
        device_type = "desktop"
    version = _clean_version(match.group("version"))
    return UserAgentInfo(
        raw=raw,
        kind="app",
        name=name,
        version=version,
        os_name=os_name,
        os_version=os_version,
        device_type=device_type,
    )


@lru_cache(maxsize=2048)
def parse_user_agent(value: Any) -> UserAgentInfo | None:
    """Interpreta um User Agent; retorna ``None`` quando não há valor."""
    if isinstance(value, bool) or value is None:
        return None
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None

    custom = _custom_app_info(raw)
    if custom:
        return custom

    if parse_ua is None:
        return UserAgentInfo(raw=raw, kind="unknown", name=raw[:80], version=None, os_name=None, os_version=None, device_type="unknown")

    try:
        ua = parse_ua(raw)
    except Exception:
        return UserAgentInfo(raw=raw, kind="unknown", name=raw[:80], version=None, os_name=None, os_version=None, device_type="unknown")

    os_name, os_version = _normalize_os(getattr(getattr(ua, "os", None), "family", None), getattr(getattr(ua, "os", None), "version_string", None))
    browser_name, browser_version = _normalize_browser(getattr(getattr(ua, "browser", None), "family", None), getattr(getattr(ua, "browser", None), "version_string", None))

    if getattr(ua, "is_bot", False):
        kind = "bot"
        device_type = "bot"
        name = browser_name or "Bot"
        version = browser_version
    else:
        kind = "browser"
        if getattr(ua, "is_tablet", False):
            device_type = "tablet"
        elif getattr(ua, "is_mobile", False):
            device_type = "smartphone"
        elif getattr(ua, "is_pc", False):
            device_type = "desktop"
        else:
            device_type = "unknown"
        name = browser_name
        version = browser_version

    return UserAgentInfo(
        raw=raw,
        kind=kind,
        name=name,
        version=version,
        os_name=os_name,
        os_version=os_version,
        device_type=device_type,
    )
