"""Блокировка реального исполнения (инвариант 1 CLAUDE.md). Прототип для PoC, в PHASE 2 переносится в src/.

Правило «запрещено всё, что не разрешено явно»:
- клиент исполнения — только sandbox или Binance с явным environment DEMO/TESTNET;
- переопределённые адреса — только из белого списка тестовых хостов;
- клиент данных может смотреть в mainnet (публичный поток), но без ключей.
"""
from __future__ import annotations

import os
from urllib.parse import urlparse

from nautilus_trader.adapters.binance import BinanceEnvironment, BinanceExecutionClientConfig
from nautilus_trader.adapters.sandbox import SandboxExecutionClientConfig

ALLOWED_ENVS = (BinanceEnvironment.DEMO, BinanceEnvironment.TESTNET)
ALLOWED_HOSTS = frozenset({
    "demo-api.binance.com", "demo-stream.binance.com", "demo-ws-api.binance.com",
    "demo-fapi.binance.com", "demo-fstream.binance.com",
    "testnet.binance.vision", "stream.testnet.binance.vision", "ws-api.testnet.binance.vision",
    "testnet.binancefuture.com", "fstream.binancefuture.com",
})


class LiveExecutionBlocked(RuntimeError):
    """Попытка настроить исполнение не на тестовой среде."""


def _check_url(name: str, url: str | None) -> None:
    if url is None:
        return
    host = (urlparse(url).hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise LiveExecutionBlocked(f"{name}={url!r}: хост {host!r} не в белом списке тестовых сред")


def assert_execution_is_simulated(config: object) -> None:
    """Пропускает только sandbox или Binance DEMO/TESTNET. Всё остальное — исключение."""
    if isinstance(config, SandboxExecutionClientConfig):
        return
    if isinstance(config, BinanceExecutionClientConfig):
        env = config.environment
        if not any(env == allowed for allowed in ALLOWED_ENVS):
            raise LiveExecutionBlocked(f"Binance environment={env!r}: разрешены только DEMO/TESTNET")
        for attr in ("base_url_http", "base_url_ws", "base_url_ws_trading"):
            _check_url(attr, getattr(config, attr, None))
        return
    raise LiveExecutionBlocked(f"Неизвестный клиент исполнения {type(config).__name__}: запрещён по умолчанию")


FORBIDDEN_ENV = ("BINANCE_API_KEY", "BINANCE_API_SECRET", "BINANCE_ED25519_KEY", "BINANCE_RSA_KEY")


def assert_no_live_keys_in_env(env: dict[str, str] | None = None) -> None:
    """Адаптер Binance в LIVE сам читает BINANCE_API_KEY. Такие переменные не должны существовать вовсе."""
    env = os.environ if env is None else env
    found = [k for k in env if k in FORBIDDEN_ENV or (k.startswith("BINANCE_") and "DEMO" not in k and "TESTNET" not in k and k.endswith(("_KEY", "_SECRET")))]
    if found:
        raise LiveExecutionBlocked(f"В окружении есть ключи реального Binance: {sorted(found)} — запуск запрещён")
