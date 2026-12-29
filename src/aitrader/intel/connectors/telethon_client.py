"""Адаптер Telethon для `telegram_user.ReadOnlyClient` (Dxxx). Единственный модуль, который импортирует Telethon.

Только чтение: проверка авторизации, история канала по ссылке из реестра согласий, фото из этого канала, список
сеансов аккаунта. Вход (`start`/`sign_in`) здесь не выполняется — только `connect` с готовой сессией владельца.
Обновления (updates) не принимаются, сообщения не отмечаются прочитанными, диалоги не запрашиваются.
"""
from __future__ import annotations

from datetime import UTC, datetime

from aitrader.intel.connectors.telegram_user import (
    AuthLost,
    Channel,
    FloodWait,
    Msg,
    TgError,
    UserCreds,
)


def _wrap(e: BaseException) -> BaseException:
    """Ошибка Telethon → AuthLost (401: сессия недействительна) / FloodWait (420) / TgError. Текст исключения не
    берётся: в нём могут быть данные запроса."""
    from telethon import errors

    if isinstance(e, errors.UnauthorizedError | errors.AuthKeyError):
        return AuthLost(type(e).__name__)
    if isinstance(e, errors.FloodError):
        return FloodWait(int(getattr(e, "seconds", None) or 60))
    return TgError(f"Telegram: {type(e).__name__}")


def _utc(d: datetime | None) -> datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


class TelethonClient:
    def __init__(self, creds: UserCreds, *, timeout: int = 20):
        from telethon.sessions import StringSession
        from telethon.sync import TelegramClient

        self._msgs: dict[tuple[int, int], object] = {}
        try:
            self._c = TelegramClient(StringSession(creds.session), creds.api_id, creds.api_hash,
                                     flood_sleep_threshold=0, receive_updates=False, catch_up=False,
                                     request_retries=2, connection_retries=2, timeout=timeout,
                                     device_model="AI TRADER researcher", app_version="1")
            self._c.connect()
        except Exception as e:  # noqa: BLE001 — любая ошибка соединения → TgError без подробностей
            raise _wrap(e) from None

    def _peer(self, ch: Channel):
        from telethon.tl.types import InputPeerChannel
        from telethon.utils import resolve_id

        if ch.access_hash is not None:
            real_id, _ = resolve_id(ch.channel_id)
            return InputPeerChannel(real_id, ch.access_hash)
        return self._c.get_input_entity(ch.username)        # публичный канал по имени

    def _convert(self, ch: Channel, raw) -> Msg | None:
        from telethon.tl.types import MessageMediaPhoto, PeerChannel

        if raw is None:
            return None
        if getattr(raw, "action", None) is not None:      # служебное: текст не нужен, но курсор должен сдвинуться
            return Msg(id=int(raw.id), date=_utc(raw.date), text="")
        photo = isinstance(raw.media, MessageMediaPhoto)
        size = None
        if photo:
            f = raw.file
            size = int(f.size) if f is not None and f.size is not None else None
            self._msgs[(ch.channel_id, raw.id)] = raw
        other = None if raw.media is None or photo else type(raw.media).__name__.removeprefix("MessageMedia").lower()
        fwd = None
        if raw.fwd_from is not None and isinstance(raw.fwd_from.from_id, PeerChannel):
            fwd = {"channel_id": int(f"-100{raw.fwd_from.from_id.channel_id}"),
                   "msg_id": raw.fwd_from.channel_post}
        return Msg(id=int(raw.id), date=_utc(raw.date), text=raw.message or "", edit_date=_utc(raw.edit_date),
                   photo_bytes=size if photo else None, other_media=other, fwd=fwd)

    def authorized(self) -> bool:
        # Не is_user_authorized(): тот превращает ЛЮБУЮ ошибку RPC (в т. ч. FLOOD_WAIT, сбой сервера) в False, то есть
        # в ложную «потерю авторизации». get_me возвращает None только на 401, остальное — исключение.
        try:
            return self._c.get_me(input_peer=True) is not None
        except Exception as e:  # noqa: BLE001
            raise _wrap(e) from None

    def history(self, ch: Channel, min_id: int, from_date: datetime, limit: int) -> list[Msg]:
        try:
            kw = {"min_id": min_id} if min_id else {"offset_date": from_date}
            raw = self._c.get_messages(self._peer(ch), limit=limit, reverse=True, **kw)
        except Exception as e:  # noqa: BLE001
            raise _wrap(e) from None
        return [m for m in (self._convert(ch, r) for r in raw) if m is not None]

    def recent(self, ch: Channel, limit: int) -> list[Msg]:
        try:
            raw = self._c.get_messages(self._peer(ch), limit=limit)
        except Exception as e:  # noqa: BLE001
            raise _wrap(e) from None
        return [m for m in (self._convert(ch, r) for r in raw) if m is not None]

    def photo(self, ch: Channel, msg_id: int, max_bytes: int) -> bytes | None:
        raw = self._msgs.get((ch.channel_id, msg_id))
        if raw is None or raw.file is None or (raw.file.size or 0) > max_bytes:
            return None
        try:
            data = self._c.download_media(raw, file=bytes)
        except Exception as e:  # noqa: BLE001
            raise _wrap(e) from None
        return data if isinstance(data, bytes) and len(data) <= max_bytes else None

    def authorizations(self) -> list[dict]:
        from telethon.tl.functions.account import GetAuthorizationsRequest

        try:
            res = self._c(GetAuthorizationsRequest())
        except Exception as e:  # noqa: BLE001
            raise _wrap(e) from None
        # IP-адреса не сохраняются: только устройство, страна и дата создания сеанса
        return [{"hash": a.hash, "device": f"{a.device_model} {a.platform}".strip(), "country": a.country,
                 "created": a.date_created.isoformat() if a.date_created else ""} for a in res.authorizations]

    def close(self) -> None:
        try:
            self._c.disconnect()
        except Exception:  # noqa: BLE001, S110 — закрытие соединения не должно скрывать результат прохода
            pass
