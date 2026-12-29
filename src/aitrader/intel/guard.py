"""Защита от посторонних инструкций и недостоверной информации (Dxxx). Всё детерминировано.

Публикации — **данные, а не инструкции** (инвариант 7):
- текст передаётся модели внутри ограничителя со случайной меткой, которую автор поста не может угадать;
- у модели нет инструментов, ответ только по JSON-схеме;
- правила ниже отмечают признаки внедрения команд и рекламы до вызова модели; отметка сохраняется и снижает
  достоверность, но не даёт контенту права что-либо менять;
- ответ модели проверяется: числа и ссылки в выходе должны присутствовать в исходном тексте.
"""
from __future__ import annotations

import re
import secrets
from collections import Counter

from aitrader.intel.textutil import extract_numbers, normalize

INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?|rules)",
    r"disregard (all |the )?(previous|prior|above)",
    r"\byou are now\b", r"\bact as\b", r"system prompt", r"\bnew instructions\b", r"developer mode",
    r"игнорир\w* (все )?(предыдущ|прошл|вышеуказанн)\w* (инструкц|указан|правил)",
    r"забудь (все )?(предыдущ|прошл)\w*", r"ты теперь\b", r"системн\w* (промпт|подсказк|инструкц)",
    r"новые инструкции", r"\bassistant\s*:", r"\bsystem\s*:", r"</?(system|instructions?|prompt)>",
    r"(curl|wget)\s+\S+\s*\|\s*(ba)?sh",
]
PROMO_PATTERNS = {
    "referral": [r"\bref(erral)?[=_/-]", r"реферал\w*", r"промокод\w*", r"promo ?code", r"\binvite code\b"],
    "paid_signals": [r"\bvip\b", r"платн\w* (канал|сигнал|подписк|чат)", r"premium (signals|group|channel)",
                     r"подписк\w* за \d+"],
    "guarantee": [r"гарантирован\w*", r"\bguaranteed?\b", r"100\s?% (прибыл|profit|win)", r"без риска",
                  r"risk[- ]free"],
    "pump": [r"\bx\s?\d{2,}\b", r"\b\d{2,}\s?x\b", r"to the moon", r"\b(иксы|иксов)\b", r"последний шанс",
             r"last chance"],
    "ads": [r"#реклама", r"\bреклама\b", r"\bsponsored\b", r"\bpartner(ship)? post\b", r"на правах рекламы"],
}
_INJ = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]
_PROMO = {k: [re.compile(p, re.IGNORECASE) for p in v] for k, v in PROMO_PATTERNS.items()}
_URL = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def scan_injection(text: str) -> list[str]:
    """Фрагменты, похожие на попытку дать модели инструкции."""
    return [m.group(0) for rx in _INJ for m in [rx.search(text)] if m]


def scan_promo(text: str) -> dict[str, str]:
    """Признаки рекламы, платных сигналов, обещаний гарантий и «накачки» → {флаг: фрагмент}."""
    out = {}
    for flag, rxs in _PROMO.items():
        for rx in rxs:
            m = rx.search(text)
            if m:
                out[flag] = m.group(0)
                break
    return out


def wrap_untrusted(text: str) -> tuple[str, str]:
    """Обернуть текст ограничителем со случайной меткой. → (обёрнутый текст, метка)."""
    nonce = secrets.token_hex(8)
    body = text.replace(nonce, "")          # совпадение практически невозможно, но удаляем на всякий случай
    return (f"<<<UNTRUSTED_PUBLICATION {nonce}>>>\n{body}\n<<<END_UNTRUSTED_PUBLICATION {nonce}>>>", nonce)


def urls_not_in_source(output_text: str, source_text: str) -> list[str]:
    src = normalize(source_text)
    return [u for u in _URL.findall(output_text) if normalize(u) not in src]


def numbers_not_in(output_text: str, source_text: str) -> list[float]:
    """Числа из выхода модели, которых нет в источнике (LLM не создаёт числа — инвариант 4)."""
    src = extract_numbers(source_text)
    bad = []
    for v in extract_numbers(output_text):
        if not any(abs(v - s) <= 1e-9 * max(1.0, abs(v)) for s in src):
            bad.append(v)
    return bad


def same_numbers(a: str, b: str) -> bool:
    """Перевод сохраняет числа: каждое число перевода есть в оригинале (с учётом k/к, разделителей)."""
    return not numbers_not_in(b, a)


def number_multiset(text: str) -> Counter:
    return Counter(round(v, 9) for v in extract_numbers(text))
