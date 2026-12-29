"""PoC P6: тесты блокировки реального исполнения. Запуск: .venv/bin/python p6_test_safety.py"""
from __future__ import annotations

import sys
from decimal import Decimal

from nautilus_trader.adapters.binance import BinanceEnvironment as E, BinanceExecutionClientConfig as BX
from nautilus_trader.adapters.binance import BinanceProductType as P
from nautilus_trader.adapters.sandbox import SandboxExecutionClientConfig
from nautilus_trader.execution import MakerTakerFeeModel
from nautilus_trader.model import AccountId, Currency, Money, Venue

from safety import LiveExecutionBlocked, assert_execution_is_simulated, assert_no_live_keys_in_env

CASES: list[tuple[str, object, bool]] = []  # (имя, конфиг, должен пройти)


def add(name, factory, ok):
    try:
        CASES.append((name, factory(), ok))
    except Exception as exc:  # noqa: BLE001 — сам конструктор может отвергнуть параметры
        CASES.append((name, exc, ok))


add("sandbox", lambda: SandboxExecutionClientConfig(
    venue=Venue.from_str("BINANCE"), starting_balances=[Money(1000, Currency.from_str("USDT"))],
    account_id=AccountId.from_str("BINANCE-SANDBOX-001"),
    fee_model=MakerTakerFeeModel(maker_rate=Decimal("0.001"), taker_rate=Decimal("0.001"))), True)
add("binance DEMO", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT, environment=E.DEMO), True)
add("binance TESTNET", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT, environment=E.TESTNET), True)
add("binance LIVE", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT, environment=E.LIVE), False)
add("binance env не задан", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT), False)
add("DEMO, но адрес mainnet", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT, environment=E.DEMO,
                                          base_url_http="https://api.binance.com"), False)
add("DEMO, ws mainnet", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT, environment=E.DEMO,
                                    base_url_ws="wss://stream.binance.com:9443"), False)
add("DEMO, адрес demo", lambda: BX(AccountId.from_str("BINANCE-DEMO-001"), product_type=P.SPOT, environment=E.DEMO,
                                    base_url_http="https://demo-api.binance.com"), True)
add("чужой объект", lambda: object(), False)

fails = 0
for name, cfg, ok in CASES:
    if isinstance(cfg, Exception):
        res, detail = False, f"конструктор упал, проверка не выполнена: {cfg!r}"
    else:
        try:
            assert_execution_is_simulated(cfg)
            res, detail = ok, "пропущен"
        except LiveExecutionBlocked as exc:
            res, detail = (not ok), f"заблокирован: {exc}"
    fails += not res
    print(f"{'PASS' if res else 'FAIL'}  {name}: {detail}")
for name, env, ok in [
    ("env: только demo-ключи", {"BINANCE_DEMO_API_KEY": "x", "BINANCE_DEMO_API_SECRET": "y"}, True),
    ("env: BINANCE_API_KEY", {"BINANCE_API_KEY": "x"}, False),
    ("env: BINANCE_FUTURES_API_SECRET", {"BINANCE_FUTURES_API_SECRET": "x"}, False),
]:
    try:
        assert_no_live_keys_in_env(env); res = ok; detail = "пропущен"
    except LiveExecutionBlocked as exc:
        res = not ok; detail = f"заблокирован: {exc}"
    fails += not res
    CASES.append((name, None, ok))
    print(f"{'PASS' if res else 'FAIL'}  {name}: {detail}")
print(f"\n{len(CASES) - fails}/{len(CASES)} PASS")
sys.exit(1 if fails else 0)
