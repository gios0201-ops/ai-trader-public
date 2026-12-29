"""Границы отложенного периода (Holdout) — СИНТЕТИЧЕСКИЕ значения публичной копии.

Настоящие границы не публикуются. Здесь стоят заведомо будущие даты, чтобы код, помечающий прогнозы из отложенного
периода, работал и проверялся тестами.
"""
from __future__ import annotations

import pandas as pd

SYNTHETIC = True
DEV_END = pd.Timestamp("2098-12-31")
HOLDOUT_START = pd.Timestamp("2099-01-01")
HOLDOUT_END = pd.Timestamp("2099-12-31")
