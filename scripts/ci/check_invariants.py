"""Проверка критических инвариантов AI TRADER (AGENTS.md) — для CI и локально.

Запуск из корня репозитория: python scripts/ci/check_invariants.py [--base <git-ref>]
--base: ветка, с которой сравнивается PR (для проверки «только дописывание» реестров испытаний).
Код возврата 0 — всё в порядке, 1 — нарушение. Сети и ключей не требует.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAILS: list[str] = []

# Тестовые домены Binance: DEMO (demo-*.binance.com), Spot Testnet (*.testnet.binance.vision),
# Futures Testnet (*.binancefuture.com). Любой другой хост в белом списке исполнения — нарушение.
TESTNET_HOST = re.compile(r"^(demo-[a-z-]+\.binance\.com|([a-z-]+\.)*testnet\.binance\.vision|([a-z-]+\.)?binancefuture\.com)$")
# Эндпоинты создания ордеров на реальных площадках. В коде их быть не должно (исполнение — только Nautilus sandbox/DEMO).
ORDER_ENDPOINTS = re.compile(r"/api/v3/order\b|/fapi/v1/order\b|/dapi/v1/order\b|/sapi/v1/margin/order\b|/v5/order/create\b|/api/v3/userDataStream\b|listenKey|/sapi/v1/capital/withdraw\b")
SECRET_FILES = (".env", ".env.*", "*.env", "secrets*", "*.key", "*.pem", "id_rsa*", "id_ed25519*", "*.p12", "*.pfx")
SECRET_ALLOW = {".env.example"}
# Утверждённые владельцем лимиты и граница отложенного периода — в закрытом файле рядом (в публичной копии его нет,
# эти проверки там пропускаются). Риск-шлюз не может быть мягче утверждённых лимитов.
PRIVATE = ROOT / "scripts/ci/invariants-private.json"
_P = json.loads(PRIVATE.read_text(encoding="utf-8")) if PRIVATE.exists() else {}
LIMITS: dict = _P.get("limits", {})
HOLDOUT: str | None = _P.get("holdout_start")


def fail(msg: str) -> None:
    FAILS.append(msg)
    print(f"FAIL  {msg}")


def ok(msg: str) -> None:
    print(f"PASS  {msg}")


def tracked() -> list[str]:
    return subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()


def check_whitelist() -> None:
    tree = ast.parse((ROOT / "poc/nautilus/safety.py").read_text())
    hosts: set[str] | None = None
    envs: list[str] | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name == "ALLOWED_HOSTS":
                hosts = {c.value for c in ast.walk(node.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
            elif name == "ALLOWED_ENVS":
                envs = [a.attr for a in ast.walk(node.value) if isinstance(a, ast.Attribute)]
    if not hosts:
        fail("safety.py: ALLOWED_HOSTS не найден")
    else:
        bad = sorted(h for h in hosts if not TESTNET_HOST.match(h))
        (fail if bad else ok)(f"белый список исполнения содержит только тестовые хосты ({len(hosts)})" + (f": лишние {bad}" if bad else ""))
    if envs is None or sorted(envs) != ["DEMO", "TESTNET"]:
        fail(f"safety.py: ALLOWED_ENVS должен быть ровно (DEMO, TESTNET), сейчас {envs}")
    else:
        ok("ALLOWED_ENVS = DEMO, TESTNET")


def check_order_endpoints(files: list[str]) -> None:
    hits = []
    for f in files:
        if f.endswith(".py") and f != "scripts/ci/check_invariants.py":
            for i, line in enumerate((ROOT / f).read_text(errors="replace").splitlines(), 1):
                if ORDER_ENDPOINTS.search(line):
                    hits.append(f"{f}:{i}")
    (fail if hits else ok)("в коде нет прямых эндпоинтов создания ордеров на реальных площадках" + (f": {hits}" if hits else ""))


def check_secret_files(files: list[str]) -> None:
    bad = [f for f in files if Path(f).name not in SECRET_ALLOW
           and any(fnmatch.fnmatch(Path(f).name, p) for p in SECRET_FILES)]
    (fail if bad else ok)("в git нет файлов секретов" + (f": {bad}" if bad else ""))
    data = [f for f in files if f.startswith("data/")]
    (fail if data else ok)("каталог data/ не в git" + (f": {data[:5]}" if data else ""))


def check_risk_limits() -> None:
    sys.path.insert(0, str(ROOT / "src"))
    if not (ROOT / "src/aitrader/paper/gateway.py").exists():      # публичная копия: ботов в ней нет
        print("SKIP  RiskLimits: модуля aitrader.paper нет в этой копии")
        return
    if set(LIMITS) != {"max_gross", "daily_loss", "max_drawdown"}:   # бот есть, а утверждённых значений нет — FAIL
        fail(f"RiskLimits: в {PRIVATE.name} нет утверждённых лимитов (max_gross, daily_loss, max_drawdown)")
        return
    from aitrader.paper.gateway import RiskLimits

    lim = RiskLimits()
    for k, v in LIMITS.items():
        cur = getattr(lim, k)
        (fail if cur > v else ok)(f"RiskLimits.{k} = {cur} (не мягче {v})")


def check_holdout() -> None:
    from aitrader import holdout

    research = (ROOT / "src/aitrader/research/engine.py").exists()
    if HOLDOUT is None:
        if research or not getattr(holdout, "SYNTHETIC", False):   # закрытый проект: значение обязательно
            fail(f"граница Holdout: в {PRIVATE.name} нет holdout_start")
            return
        print("SKIP  граница Holdout: в этой копии граница синтетическая")
        return
    start = str(holdout.HOLDOUT_START.date())
    (fail if start != HOLDOUT else ok)(f"holdout.HOLDOUT_START = {start}")
    if not research:                                               # публичная копия (Dxxx): исследований в ней нет
        print("SKIP  engine.HoldoutLocked: исследовательского слоя нет в этой копии")
        return
    from aitrader.research import engine

    (ok if engine.HOLDOUT_START == holdout.HOLDOUT_START else fail)("engine берёт границу Holdout из aitrader.holdout")
    (ok if issubclass(engine.HoldoutLocked, Exception) else fail)("engine.HoldoutLocked определён")


def check_append_only(base: str | None) -> None:
    if not base:
        print("SKIP  реестры испытаний: --base не задан (проверка только для PR)")
        return
    out = subprocess.run(["git", "diff", "--numstat", f"{base}...HEAD", "--", "docs/…"],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    bad = [line.split("\t")[2] for line in out.splitlines() if line.split("\t")[1] not in ("0", "-")]
    (fail if bad else ok)("реестры испытаний только дописываются" + (f": удалены/изменены строки в {bad}" if bad else ""))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=None)
    args = ap.parse_args()
    files = tracked()
    check_whitelist()
    check_order_endpoints(files)
    check_secret_files(files)
    check_risk_limits()
    check_holdout()
    check_append_only(args.base)
    print(f"\n{'НАРУШЕНИЙ: ' + str(len(FAILS)) if FAILS else 'Все инварианты соблюдены'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
