"""Telegram MTProto (Dxxx): только каналы с согласием, только чтение, история, правки, фото, авторизация. Подделки
вместо Telegram — сеть и Telethon не нужны (кроме отдельного теста адаптера, если Telethon установлен)."""
from __future__ import annotations

import ast
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from ops_files import need_file

from aitrader.intel.connectors import telegram_user as tu
from aitrader.intel.schema import connect
from aitrader.intel.store import may_send_to_llm

ROOT = Path(__file__).resolve().parents[1]
SESSION = "1" + "A" * 300
CREDS = tu.UserCreds(12345, "0" * 32, SESSION)
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


def _ch(cid=-1001111111111, images=False, hist="2026-12-01"):
    return tu.Channel(cid, 777, None, f"Канал {cid}", "согласие автора 28.12 письменно", "2026-12-28",
                      date.fromisoformat(hist), images)


def _m(i, day=10, text=None, edit=None, photo=None):
    return tu.Msg(i, datetime(2026, 12, day, tzinfo=UTC) + timedelta(minutes=i), text if text is not None else f"пост {i}",
                  edit_date=edit, photo_bytes=photo)


class Fake:
    """Подделка ReadOnlyClient: история по каналам; журнал вызовов."""
    def __init__(self, msgs: dict[int, list[tu.Msg]], *, authorized=True, flood_on=None, auths=None):
        self.msgs, self.auth, self.flood_on = msgs, authorized, flood_on
        self.calls: list[tuple] = []
        self.auths = auths if auths is not None else [{"hash": 1, "device": "srv Linux", "country": "UZ",
                                                       "created": "2026-12-29", "ip": "1.2.3.4"}]
        self.closed = False

    def __call__(self, creds):
        self.calls.append(("connect", creds.fingerprint()))
        return self

    def authorized(self):
        if isinstance(self.auth, Exception):
            raise self.auth
        return self.auth

    def history(self, ch, min_id, from_date, limit):
        self.calls.append(("history", ch.channel_id, min_id))
        if self.flood_on == "history":
            raise tu.FloodWait(120)
        ms = sorted((m for m in self.msgs.get(ch.channel_id, []) if m.id > min_id and m.date >= from_date),
                    key=lambda m: m.id)
        return ms[:limit]

    def recent(self, ch, limit):
        self.calls.append(("recent", ch.channel_id))
        return sorted(self.msgs.get(ch.channel_id, []), key=lambda m: -m.id)[:limit]

    def photo(self, ch, msg_id, max_bytes):
        self.calls.append(("photo", ch.channel_id, msg_id))
        return f"jpeg-{msg_id % 2}".encode()                       # два разных изображения на все сообщения

    def authorizations(self):
        return self.auths

    def close(self):
        self.closed = True


@pytest.fixture
def con():
    return connect(":memory:")


def cfg(tmp_path, **kw):
    return tu.TgUserConfig(enabled=True, media_dir=tmp_path / "media", per_request=3, **kw)


def test_history_from_consent_date_pagination_and_dedup(con, tmp_path):
    ch = _ch(hist="2026-12-05")
    msgs = [_m(1, day=1)] + [_m(i) for i in range(2, 10)]           # пост 1 — до разрешённой даты
    f = Fake({ch.channel_id: msgs})
    rep, ev = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    assert rep["state"] == "ok" and rep["new"] == 8 and not ev
    assert con.execute("SELECT count(*) FROM publications").fetchone()[0] == 8
    assert not con.execute("SELECT 1 FROM publications WHERE external_id = '1'").fetchone()
    src = con.execute("SELECT * FROM sources WHERE connector = 'telegram_user'").fetchone()
    assert src["access"] == "private" and src["ai_allowed"] == 0 and not may_send_to_llm(src)
    assert f.closed
    rep2, _ = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW + timedelta(minutes=5))
    assert rep2["new"] == 0 and rep2["changed"] == 0                 # повтор не дублирует
    assert ("history", ch.channel_id, 9) in f.calls                  # курсор min_id сохранён


def test_edit_becomes_new_version(con, tmp_path):
    ch = _ch()
    f = Fake({ch.channel_id: [_m(1), _m(2)]})
    tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    f.msgs[ch.channel_id][0] = _m(1, text="пост 1 (исправлено)", edit=NOW)
    rep, _ = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW + timedelta(minutes=5))
    assert rep["changed"] == 1
    pid = con.execute("SELECT id FROM publications WHERE external_id = '1'").fetchone()[0]
    assert con.execute("SELECT count(*) FROM publication_versions WHERE publication_id = ?", (pid,)).fetchone()[0] == 2


def test_only_consented_channels_are_opened(con, tmp_path):
    a, b = _ch(-1001111111111), _ch(-1002222222222)
    f = Fake({a.channel_id: [_m(1)], b.channel_id: [_m(1)]})
    tu.poll(con, f, CREDS, [a, b], cfg(tmp_path), NOW)
    # отзыв согласия: канал b убран из реестра → пауза, больше не открывается
    f.calls.clear()
    rep, _ = tu.poll(con, f, CREDS, [a], cfg(tmp_path), NOW + timedelta(minutes=5))
    assert rep["paused_revoked"] == 1
    assert all(c[1] != b.channel_id for c in f.calls if c[0] in ("history", "recent", "photo"))
    st = con.execute("SELECT status, import_allowed FROM sources WHERE key = ?", (tu.source_key(b),)).fetchone()
    assert (st["status"], st["import_allowed"]) == ("paused", 0)
    # пауза из ATLAS не снимается реестром
    con.execute("UPDATE sources SET status = 'paused' WHERE key = ?", (tu.source_key(a),))
    f.calls.clear()
    rep, _ = tu.poll(con, f, CREDS, [a], cfg(tmp_path), NOW + timedelta(minutes=10))
    assert rep["state"] == "нет каналов с согласием в реестре" and not f.calls


def test_photos_only_with_image_consent_and_stored_once(con, tmp_path):
    with_img, no_img = _ch(-1001111111111, images=True), _ch(-1002222222222, images=False)
    big = tu.TgUserConfig().media_max_bytes + 1
    f = Fake({with_img.channel_id: [_m(1, photo=100), _m(2, photo=100), _m(3, photo=100), _m(4, photo=big)],
              no_img.channel_id: [_m(1, photo=100)]})
    tu.poll(con, f, CREDS, [with_img, no_img], cfg(tmp_path), NOW)
    photos = [c for c in f.calls if c[0] == "photo"]
    assert {c[1] for c in photos} == {with_img.channel_id} and {c[2] for c in photos} == {1, 2, 3}
    files = list((tmp_path / "media").rglob("*.jpg"))
    assert len(files) == 2                                            # одинаковые картинки — один файл
    t = con.execute("SELECT p.text, p.meta FROM publications p JOIN sources s ON s.id = p.source_id "
                    "WHERE s.key = ? AND p.external_id = '1'", (tu.source_key(no_img),)).fetchone()
    assert "[вложение: изображение]" in t["text"] and "media" not in json.loads(t["meta"])
    f.calls.clear()
    tu.poll(con, f, CREDS, [with_img, no_img], cfg(tmp_path), NOW + timedelta(minutes=5))
    assert not [c for c in f.calls if c[0] == "photo"]                # повторно не скачивается


def test_auth_lost_stops_until_new_login(con, tmp_path):
    ch = _ch()
    f = Fake({ch.channel_id: [_m(1)]}, authorized=tu.AuthLost("AuthKeyUnregisteredError"))
    rep, ev = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    assert rep["state"] == "авторизация потеряна" and "авторизация потеряна" in ev[0]["text"]
    f.calls.clear()
    rep, ev = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW + timedelta(minutes=5))
    assert not f.calls and not ev and "новый вход" in rep["state"]   # без попыток входа
    f.auth = True
    new = tu.UserCreds(12345, "0" * 32, "1" + "B" * 300)              # владелец вошёл заново
    rep, _ = tu.poll(con, f, new, [ch], cfg(tmp_path), NOW + timedelta(minutes=10))
    assert rep["state"] == "ok" and rep["new"] == 1


def test_flood_wait_is_obeyed(con, tmp_path):
    ch = _ch()
    f = Fake({ch.channel_id: [_m(1)]}, flood_on="history")
    rep, _ = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    assert "120" in rep["state"]
    f.flood_on, n = None, len(f.calls)
    rep, _ = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW + timedelta(seconds=60))
    assert len(f.calls) == n and "ожидание" in rep["state"]
    rep, _ = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW + timedelta(seconds=200))
    assert rep["state"] == "ok"


def test_new_session_alert_without_ip(con, tmp_path):
    ch = _ch()
    f = Fake({ch.channel_id: []})
    _, ev = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    assert not ev                                                     # первый снимок — без события
    f.auths = f.auths + [{"hash": 2, "device": "Unknown Android", "country": "XX", "created": "2026-12-30",
                          "ip": "5.6.7.8"}]
    _, ev = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW + timedelta(hours=25))
    assert len(ev) == 1 and "Новый вход" in ev[0]["text"] and "Unknown Android" in ev[0]["text"]
    dump = json.dumps([dict(r) for r in con.execute("SELECT * FROM settings")])
    assert "1.2.3.4" not in dump and "5.6.7.8" not in dump


def test_no_secrets_in_state_views_or_events(con, tmp_path):
    ch = _ch()
    f = Fake({ch.channel_id: [_m(1)]})
    rep, ev = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    blob = json.dumps([rep, ev, tu.status(con), [dict(r) for r in con.execute("SELECT * FROM settings")]],
                      ensure_ascii=False)
    assert SESSION not in blob and "0" * 32 not in blob and SESSION[:40] not in blob
    assert SESSION not in repr(CREDS)


def test_creds_and_registry_validation(monkeypatch, tmp_path):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    (tmp_path / tu.USER_ENV).write_text("")
    assert tu.load_creds() is None
    (tmp_path / tu.USER_ENV).write_text(json.dumps({"api_id": 1, "api_hash": "zz", "session": SESSION}))
    with pytest.raises(ValueError):
        tu.load_creds()
    (tmp_path / tu.USER_ENV).write_text(json.dumps({"api_id": 1, "api_hash": "a" * 32, "session": SESSION}))
    assert tu.load_creds().api_id == 1
    reg = {"format": 1, "channels": [{"channel_id": -1001111111111, "access_hash": 5, "title": "x",
                                      "consent_basis": "", "history_from": "2026-12-01"}]}
    (tmp_path / tu.CHANNELS_ENV).write_text(json.dumps(reg))
    with pytest.raises(ValueError, match="основание"):
        tu.load_channels()
    reg["channels"][0]["consent_basis"] = "письменное согласие"
    reg["channels"][0]["channel_id"] = 12345                          # не канал (личный чат/группа)
    (tmp_path / tu.CHANNELS_ENV).write_text(json.dumps(reg))
    with pytest.raises(ValueError, match="-100"):
        tu.load_channels()
    with pytest.raises(ValueError):
        tu.TgUserConfig.from_dict({"request_pause_s": 0.1})
    assert tu.TgUserConfig.from_dict({"enabled": "yes"}).enabled is False


FORBIDDEN = {"send_message", "send_file", "forward_messages", "edit_message", "delete_messages", "send_read_acknowledge",
             "iter_dialogs", "get_dialogs", "JoinChannelRequest", "ImportChatInviteRequest", "SendMessageRequest",
             "SendReactionRequest", "GetMessagesViewsRequest", "ReadHistoryRequest", "GetDialogsRequest",
             "sign_up", "action", "send_code_request"}


def _names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute):
            out.add(n.attr)
        elif isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.alias):
            out.add(n.name.rsplit(".", 1)[-1])
    return out


def test_adapter_and_login_are_read_only():
    adapter = _names(ROOT / "src/aitrader/intel/connectors/telethon_client.py")
    login = _names(need_file("src/aitrader/intel/tglogin.py"))
    assert not adapter & FORBIDDEN and not login & FORBIDDEN
    assert not adapter & {"start", "sign_in"}                         # служба сама не входит
    src = (ROOT / "src/aitrader/intel/tglogin.py").read_text()
    assert "import aitrader" not in src                               # запуск python -I от имени владельца


@pytest.mark.ops
def test_unit_keys_and_root_setup_wired():
    unit = (ROOT / "ops/systemd/researcher/example-intel.service").read_text()
    assert "LoadCredential=INTEL_TG_USER:/etc/example-intel/telegram-user.json" in unit
    assert "LoadCredential=INTEL_TG_CHANNELS:/etc/example-intel/telegram-channels.json" in unit
    keys = (ROOT / "scripts/ops/researcher-keys.sh").read_text()
    assert "telegram-session|telegram-channels)" in keys and 'runuser -u "$u" --' in keys
    setup = (ROOT / "scripts/ops/researcher-root-setup.sh").read_text()
    assert "telegram-user.json telegram-channels.json" in setup
    deploy = (ROOT / "scripts/ops/researcher-deploy.sh").read_text()
    assert "--group telegram" in deploy


def test_cycle_step_states(tmp_path, monkeypatch):
    m = pytest.importorskip("aitrader.intel.__main__")  # закрытый модуль (Dxxx)

    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    c = connect(":memory:")
    base = m.Config(views=tmp_path / "views")
    assert "выключено" in m._telegram_user(c, base, True)["state"]
    on = m.Config(views=tmp_path / "views", telegram_user=tu.TgUserConfig(enabled=True))
    assert m._telegram_user(c, on, True)["state"] == m.NET_OFF
    view = json.loads((tmp_path / "views" / "telegram.json").read_text())
    assert view["kind"] == "telegram" and view["keys"] == {"session": "none", "channels": "none"}


def test_telethon_adapter_mapping():
    pytest.importorskip("telethon")
    from telethon import errors
    from telethon.tl.types import Message, MessageFwdHeader, PeerChannel

    from aitrader.intel.connectors import telethon_client as tc

    assert isinstance(tc._wrap(errors.AuthKeyUnregisteredError(request=None)), tu.AuthLost)
    fw = tc._wrap(errors.FloodWaitError(request=None, capture=42))
    assert isinstance(fw, tu.FloodWait) and fw.seconds == 42
    a = tc.TelethonClient.__new__(tc.TelethonClient)
    a._msgs = {}
    raw = Message(id=7, peer_id=PeerChannel(1111111111), date=datetime(2026, 12, 20, tzinfo=UTC), message="текст",
                  fwd_from=MessageFwdHeader(date=datetime(2026, 12, 1, tzinfo=UTC), from_id=PeerChannel(42),
                                            channel_post=3))
    msg = a._convert(_ch(), raw)
    assert msg.id == 7 and msg.text == "текст" and msg.fwd == {"channel_id": -10042, "msg_id": 3}


# ------------------------------------------------------------------ исправления по ревью PR #55

class _Tty:
    """Подделка терминала владельца: ответы по очереди, всё выведенное — в buf."""
    def __init__(self, answers):
        import io
        self.f, self.answers = io.StringIO(), list(answers)

    def say(self, text):
        self.f.write(text + "\n")

    def ask(self, prompt):
        return self.answers.pop(0)

    secret = ask


def _fake_client_module(monkeypatch, tglogin, *, entity_error=None):
    class Sess:
        def save(self):
            return SESSION

    class C:
        session = Sess()
        logged_out = False

        def start(self, **kw):
            print("Signed in successfully as X; remember to not break the ToS")   # как Telethon 1.46 start()

        def get_me(self):
            return type("Me", (), {"bot": False})()

        def get_entity(self, name):
            if entity_error:
                raise entity_error

        def disconnect(self):
            pass

        def log_out(self):
            C.logged_out = True

    monkeypatch.setattr(tglogin, "_client", lambda *a, **k: C())
    return C


def test_login_result_is_last_stdout_line_and_telethon_print_goes_to_tty(monkeypatch, capsys):
    pytest.importorskip("telethon")
    need_file("src/aitrader/intel/tglogin.py")
    from aitrader.intel import tglogin

    _fake_client_module(monkeypatch, tglogin)
    tty = _Tty(["12345", "a" * 32, "+998", "11111", "pw", ""])          # пустая ссылка — каналов нет
    monkeypatch.setattr(tglogin, "Tty", lambda: tty)
    assert tglogin.main(["x", "login"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1 and json.loads(out[0])["user"]["session"] == SESSION
    assert "Signed in successfully" in tty.f.getvalue()                 # не в канал к root


def test_channel_lookup_error_does_not_lose_login(monkeypatch, capsys):
    pytest.importorskip("telethon")
    need_file("src/aitrader/intel/tglogin.py")
    from aitrader.intel import tglogin

    C = _fake_client_module(monkeypatch, tglogin, entity_error=ValueError("no such user"))
    tty = _Tty(["12345", "a" * 32, "+998", "11111", "pw", "@nosuchchannel", ""])
    monkeypatch.setattr(tglogin, "Tty", lambda: tty)
    assert tglogin.main(["x", "login"]) == 0
    assert json.loads(capsys.readouterr().out)["user"]["session"] == SESSION and not C.logged_out
    assert "не найдено" in tty.f.getvalue()


def test_channels_mode_uses_temporary_login_and_logs_out(monkeypatch, capsys):
    pytest.importorskip("telethon")
    need_file("src/aitrader/intel/tglogin.py")
    from aitrader.intel import tglogin

    C = _fake_client_module(monkeypatch, tglogin)
    monkeypatch.setattr(tglogin, "Tty", lambda: _Tty(["12345", "a" * 32, "+998", "11111", "pw", ""]))
    assert tglogin.main(["x", "channels"]) == 0
    res = json.loads(capsys.readouterr().out)
    assert "user" not in res and C.logged_out                            # сессия службы не участвует


def _writer_src() -> str:
    t = (ROOT / "scripts/ops/researcher-keys.sh").read_text()
    a = t.index("writer=$(cat <<'PY'\n") + len("writer=$(cat <<'PY'\n")
    return t[a:t.index("\nPY\n)", a)]


@pytest.mark.ops
def test_keys_writer_takes_last_line_and_writes_600(tmp_path):
    import subprocess
    import sys

    good = json.dumps({"user": {"api_id": 1, "api_hash": "a" * 32, "session": SESSION},
                       "channels": {"format": 1, "channels": [{"channel_id": -1001111111111, "consent_basis": "да"}]}})
    r = subprocess.run([sys.executable, "-I", "-c", _writer_src(), str(tmp_path)], input=f"Signed in…\n{good}\n",
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert SESSION not in r.stdout + r.stderr
    f = tmp_path / "telegram-user.json"
    assert json.loads(f.read_text())["session"] == SESSION and (f.stat().st_mode & 0o777) == 0o600
    r = subprocess.run([sys.executable, "-I", "-c", _writer_src(), str(tmp_path / "none")], input="мусор\n",
                       capture_output=True, text=True, check=False)
    assert r.returncode != 0 and "ничего не записано" in r.stderr


def test_adapter_auth_check_does_not_turn_flood_into_auth_loss():
    pytest.importorskip("telethon")
    from telethon import errors

    from aitrader.intel.connectors import telethon_client as tc

    a = tc.TelethonClient.__new__(tc.TelethonClient)

    class C:
        def __init__(self, exc=None, me=True):
            self.exc, self.me = exc, me

        def get_me(self, input_peer=False):
            if self.exc:
                raise self.exc
            return self.me

    a._c = C(errors.FloodWaitError(request=None, capture=30))
    with pytest.raises(tu.FloodWait):
        a.authorized()
    a._c = C(me=None)
    assert a.authorized() is False                                       # только 401 → «не авторизован»
    a._c = C(errors.RpcCallFailError(request=None))
    with pytest.raises(tu.TgError):
        a.authorized()
    assert isinstance(tc._wrap(errors.AuthKeyPermEmptyError(request=None)), tu.AuthLost)
    assert isinstance(tc._wrap(errors.FloodTestPhoneWaitError(request=None, capture=5)), tu.FloodWait)


def test_connect_failure_still_records_state(con, tmp_path):
    def factory(creds):
        raise tu.TgError("Telegram: ConnectionError")

    rep, _ = tu.poll(con, factory, CREDS, [_ch()], cfg(tmp_path), NOW)
    assert rep["state"] == "ошибка" and tu.status(con)["last_poll_at"] == NOW.isoformat(timespec="seconds")


def test_revocation_while_paused_clears_import_permission(con, tmp_path):
    a = _ch()
    f = Fake({a.channel_id: [_m(1)]})
    tu.poll(con, f, CREDS, [a], cfg(tmp_path), NOW)
    con.execute("UPDATE sources SET status = 'paused' WHERE key = ?", (tu.source_key(a),))
    tu.poll(con, f, CREDS, [], cfg(tmp_path), NOW + timedelta(minutes=5))
    r = con.execute("SELECT status, import_allowed FROM sources WHERE key = ?", (tu.source_key(a),)).fetchone()
    assert (r["status"], r["import_allowed"]) == ("paused", 0)


def test_registry_errors_do_not_echo_values(monkeypatch, tmp_path):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    for bad in ({"channel_id": -1001111111111, "access_hash": "secret-hash-123", "consent_basis": "x",
                 "history_from": "2026-12-01"}, "не объект"):
        (tmp_path / tu.CHANNELS_ENV).write_text(json.dumps({"format": 1, "channels": [bad]}))
        with pytest.raises(ValueError) as e:
            tu.load_channels()
        assert "secret-hash-123" not in str(e.value)


def test_service_messages_advance_cursor(con, tmp_path):
    ch = _ch()
    msgs = [_m(i, text="") for i in range(1, 4)] + [_m(4)]               # три служебных, потом пост
    f = Fake({ch.channel_id: msgs})
    rep, _ = tu.poll(con, f, CREDS, [ch], cfg(tmp_path), NOW)
    assert rep["new"] == 1 and ("history", ch.channel_id, 3) in f.calls  # курсор прошёл служебные
