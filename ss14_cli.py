#!/usr/bin/env python3
"""A small CLI for the official Space Station 14 Auth API and server status API.

This is an HTTP/API client, not a replacement for the RobustToolbox game client.
It can manage the current user's SS14 Auth session and inspect a server's public
/status and /info endpoints.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

from ss14_protocol import (
    ProtocolError,
    build_msg_encryption_response,
    decode_base64,
    make_auth_hash,
    parse_msg_encryption_request,
    seal_auth_material,
)

DEFAULT_AUTH_URL = "https://auth.spacestation14.com"
USER_AGENT = "ss14-cli/1.0 (+https://spacestation14.com/)"
TIMEOUT_SECONDS = 15


class SS14Error(RuntimeError):
    """An expected API, HTTP, or local-session error."""


def default_session_path() -> Path:
    if os.name == "nt":
        root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return root / "ss14-cli" / "session.json"


def read_json_bytes(data: bytes) -> Any:
    if not data:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return data.decode("utf-8", errors="replace")


def http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    request_headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)

    body = None if payload is None else json.dumps(payload).encode("utf-8")
    req = Request(url, data=body, headers=request_headers, method=method.upper())
    try:
        with urlopen(req, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read()
            return response.status, read_json_bytes(raw)
    except HTTPError as exc:
        raw = exc.read()
        return exc.code, read_json_bytes(raw)
    except (URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise SS14Error(f"Не удалось подключиться к {url}: {reason}") from exc


def explain_api_error(status: int, data: Any) -> str:
    if isinstance(data, dict):
        code = data.get("code") or data.get("Code")
        errors = data.get("errors") or data.get("Errors")
        if isinstance(errors, list):
            detail = "; ".join(str(x) for x in errors if x)
        else:
            detail = str(data.get("message") or data.get("Message") or "")
        if code:
            detail = f"{code}: {detail}" if detail else str(code)
        if detail:
            return f"HTTP {status}: {detail}"
    if isinstance(data, str) and data.strip():
        return f"HTTP {status}: {data.strip()}"
    return f"HTTP {status}: запрос отклонён сервером"


class SessionStore:
    def __init__(self, path: Path):
        self.path = path.expanduser()

    def load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise SS14Error("Локальная сессия не найдена. Сначала выполни команду login.") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise SS14Error(f"Не удалось прочитать файл сессии {self.path}: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("token"), str):
            raise SS14Error(f"Файл сессии {self.path} повреждён или не содержит token")
        return data

    def save(self, data: dict[str, Any]) -> None:
        parent = self.path.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                os.chmod(parent, stat.S_IRWXU)
            fd, temp_name = tempfile.mkstemp(prefix=".session-", dir=str(parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    json.dump(data, file, ensure_ascii=False, indent=2)
                    file.write("\n")
                if os.name != "nt":
                    os.chmod(temp_name, stat.S_IRUSR | stat.S_IWUSR)
                os.replace(temp_name, self.path)
            finally:
                try:
                    os.unlink(temp_name)
                except FileNotFoundError:
                    pass
        except OSError as exc:
            raise SS14Error(f"Не удалось сохранить сессию в {self.path}: {exc}") from exc

    def delete(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError as exc:
            raise SS14Error(f"Не удалось удалить локальную сессию: {exc}") from exc


class AuthAPI:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise SS14Error("Некорректный --auth-url: нужен адрес вида https://auth.example.com")

    def url(self, path: str) -> str:
        return self.base_url + path

    def authenticate(self, username: str, password: str, tfa_code: str | None = None) -> tuple[int, Any]:
        payload: dict[str, Any] = {"username": username, "password": password}
        if tfa_code:
            payload["tfaCode"] = tfa_code
        return http_json("POST", self.url("/api/auth/authenticate"), payload=payload)

    def ping(self, token: str) -> tuple[int, Any]:
        return http_json(
            "GET",
            self.url("/api/auth/ping"),
            headers={"Authorization": f"SS14Auth {token}"},
        )

    def refresh(self, token: str) -> tuple[int, Any]:
        return http_json("POST", self.url("/api/auth/refresh"), payload={"token": token})

    def logout(self, token: str) -> tuple[int, Any]:
        return http_json("POST", self.url("/api/auth/logout"), payload={"token": token})

    def register_join_hash(self, token: str, hash_base64: str, hwid: str | None = None) -> tuple[int, Any]:
        return http_json(
            "POST",
            self.url("/api/session/join"),
            payload={"hash": hash_base64, "hwid": hwid},
            headers={"Authorization": f"SS14Auth {token}"},
        )


def print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def cmd_login(args: argparse.Namespace) -> int:
    api = AuthAPI(args.auth_url)
    store = SessionStore(args.session_file)
    username = args.username or input("SS14 username/email: ").strip()
    if not username:
        raise SS14Error("Имя пользователя не может быть пустым")
    password = getpass.getpass("SS14 password: ")
    if not password:
        raise SS14Error("Пароль не может быть пустым")

    status, data = api.authenticate(username, password)
    if status == 401 and isinstance(data, dict) and (data.get("code") or data.get("Code")) == "TfaRequired":
        code = getpass.getpass("2FA code: ").strip()
        if not code:
            raise SS14Error("Для этого аккаунта требуется 2FA-код")
        status, data = api.authenticate(username, password, code)

    if status != 200 or not isinstance(data, dict):
        raise SS14Error(explain_api_error(status, data))

    token = data.get("token") or data.get("Token")
    returned_username = data.get("username") or data.get("Username") or username
    user_id = data.get("userId") or data.get("UserId")
    expire_time = data.get("expireTime") or data.get("ExpireTime")
    if not isinstance(token, str) or not token:
        raise SS14Error("Auth API вернул 200, но в ответе нет токена")

    store.save({
        "auth_url": api.base_url,
        "token": token,
        "username": returned_username,
        "user_id": user_id,
        "expire_time": expire_time,
        "saved_at": datetime.now(timezone.utc).isoformat(),
    })
    print(f"Вход выполнен: {returned_username}")
    if user_id:
        print(f"User ID: {user_id}")
    if expire_time:
        print(f"Токен действителен до: {expire_time}")
    print(f"Локальная сессия: {store.path}")
    return 0


def load_api_and_session(args: argparse.Namespace) -> tuple[AuthAPI, SessionStore, dict[str, Any]]:
    store = SessionStore(args.session_file)
    session = store.load()
    base_url = args.auth_url or session.get("auth_url") or DEFAULT_AUTH_URL
    return AuthAPI(base_url), store, session


def cmd_ping(args: argparse.Namespace) -> int:
    api, _, session = load_api_and_session(args)
    status, data = api.ping(session["token"])
    if status != 200:
        raise SS14Error(explain_api_error(status, data))
    print(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False))
    return 0


def cmd_refresh(args: argparse.Namespace) -> int:
    api, store, session = load_api_and_session(args)
    status, data = api.refresh(session["token"])
    if status != 200 or not isinstance(data, dict):
        raise SS14Error(explain_api_error(status, data))
    new_token = data.get("newToken") or data.get("NewToken")
    expire_time = data.get("expireTime") or data.get("ExpireTime")
    if not isinstance(new_token, str) or not new_token:
        raise SS14Error("Auth API вернул 200, но в ответе нет нового токена")
    session["token"] = new_token
    session["expire_time"] = expire_time
    session["refreshed_at"] = datetime.now(timezone.utc).isoformat()
    store.save(session)
    print("Токен обновлён.")
    if expire_time:
        print(f"Действителен до: {expire_time}")
    return 0


def cmd_join_ticket(args: argparse.Namespace) -> int:
    """Answer a real MsgEncryptionRequest challenge and register its auth hash."""
    api, _, session = load_api_and_session(args)
    user_id = session.get("user_id")
    if not user_id:
        raise SS14Error("В локальной сессии нет user_id; перелогинься через login")

    try:
        embedded_public_key = b""
        if args.challenge_base64:
            challenge_bytes = decode_base64(args.challenge_base64, "challenge")
            verify_token, embedded_public_key, want_hwid = parse_msg_encryption_request(challenge_bytes)
        else:
            verify_token = decode_base64(args.verify_token, "verify token")
            want_hwid = False

        supplied_public_key = b""
        if args.server_public_key:
            supplied_public_key = decode_base64(args.server_public_key, "server public key")
        elif args.server_info_url and not embedded_public_key:
            info_base = normalize_server_base(args.server_info_url)
            status_code, info_data = http_json("GET", urljoin(info_base + "/", "info"))
            if status_code != 200 or not isinstance(info_data, dict):
                raise SS14Error(explain_api_error(status_code, info_data))
            auth_data = info_data.get("auth") or info_data.get("Auth") or {}
            if not isinstance(auth_data, dict):
                raise SS14Error("В /info нет корректного объекта auth")
            public_key_b64 = auth_data.get("public_key") or auth_data.get("publicKey") or auth_data.get("PublicKey")
            if not isinstance(public_key_b64, str) or not public_key_b64:
                raise SS14Error("В /info отсутствует auth.public_key")
            supplied_public_key = decode_base64(public_key_b64, "server public key")

        if embedded_public_key:
            if supplied_public_key and supplied_public_key != embedded_public_key:
                raise ProtocolError("Публичный ключ из challenge не совпадает с указанным ключом /info")
            public_key = embedded_public_key
        else:
            public_key = supplied_public_key
        if len(public_key) != 32:
            raise ProtocolError(
                "В challenge нет server public key. Укажи --server-info-url или --server-public-key "
                "(например, если ключ уже закеширован клиентом)."
            )
        if len(verify_token) != 4:
            raise ProtocolError(f"verify token должен быть 4 байта, получено {len(verify_token)}")

        shared_secret = os.urandom(32)
        auth_hash = make_auth_hash(shared_secret, public_key)
        sealed_data = seal_auth_material(shared_secret, verify_token, public_key)
        message_body = build_msg_encryption_response(user_id, sealed_data)
    except ProtocolError as exc:
        raise SS14Error(str(exc)) from exc

    # RobustToolbox sends the standard Base64 digest in POST /api/session/join.
    # The server independently recomputes the URL-safe form for hasJoined.
    auth_hash_b64 = base64.b64encode(auth_hash).decode("ascii")
    status, data = api.register_join_hash(session["token"], auth_hash_b64, hwid=None)
    if not 200 <= status < 300:
        raise SS14Error(explain_api_error(status, data))

    print("Auth proof зарегистрирован. Ответ сформирован для MsgEncryptionResponse.")
    print("Не публикуй этот пакет: он привязан к одноразовому challenge и живёт недолго.")
    print_json({
        "user_id": str(user_id),
        "sealed_data_base64": base64.b64encode(sealed_data).decode("ascii"),
        "msg_encryption_response_body_base64": base64.b64encode(message_body).decode("ascii"),
        "msg_encryption_response_body_hex": message_body.hex(),
        "legacy_hwid": "omitted",
        "server_requested_hwid": want_hwid,
    })
    print("Это тело сообщения RobustToolbox, не полный Lidgren UDP-пакет.")
    return 0


def cmd_logout(args: argparse.Namespace) -> int:
    api, store, session = load_api_and_session(args)
    status, data = api.logout(session["token"])
    if status not in (200, 204):
        raise SS14Error(explain_api_error(status, data))
    store.delete()
    print("Сессия отозвана на Auth-сервере, локальный токен удалён.")
    return 0


def normalize_server_base(raw: str) -> str:
    value = raw.strip().rstrip("/")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise SS14Error(
            "Для server-info укажи HTTP(S)-адрес status API, например https://game.example.org:1212. "
            "Это не UDP-адрес игрового подключения."
        )
    return value


def cmd_connect(args: argparse.Namespace) -> int:
    """Hand an SS14 server URI to the OS-registered game launcher."""
    uri = args.server_uri.strip()
    parsed = urlsplit(uri)
    if parsed.scheme not in {"ss14", "ss14s"} or not (parsed.netloc or parsed.path):
        raise SS14Error("Ожидается URI вида ss14://host:port или ss14s://host:port")

    try:
        if os.name == "nt":
            os.startfile(uri)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            opener = shutil.which("xdg-open")
            if not opener:
                raise SS14Error("Не найден xdg-open; открой URI вручную в системе с установленным SS14 Launcher")
            subprocess.Popen([opener, uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except SS14Error:
        raise
    except OSError as exc:
        raise SS14Error(f"Не удалось передать URI системному обработчику: {exc}") from exc

    print("URI передан системному обработчику ss14://. Если установлен SS14 Launcher, он должен открыть подключение.")
    return 0


def cmd_server_info(args: argparse.Namespace) -> int:
    base = normalize_server_base(args.server_url)
    result: dict[str, Any] = {"server_url": base}
    errors: dict[str, str] = {}
    for endpoint in ("status", "info"):
        try:
            status, data = http_json("GET", urljoin(base + "/", endpoint))
            if status == 200:
                result[endpoint] = data
            else:
                errors[endpoint] = explain_api_error(status, data)
        except (SS14Error, ProtocolError) as exc:
            errors[endpoint] = str(exc)
    if errors:
        result["errors"] = errors
    print_json(result)
    return 0 if "status" in result or "info" in result else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ss14-cli",
        description="CLI для SS14 Auth API и публичного Server Status API",
        epilog=(
            "Пример: ss14-cli login --username my_login\n"
            "Пример: ss14-cli ping\n"
            "Пример: ss14-cli server-info https://game.example.org:1212\n"
            "Пример: ss14-cli auth-response --server-info-url https://game.example.org:1212 --verify-token BASE64"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--auth-url",
        default=None,
        help=f"базовый URL Auth API (по умолчанию: {DEFAULT_AUTH_URL}; можно задать SS14_AUTH_URL)",
    )
    parser.add_argument(
        "--session-file",
        type=Path,
        default=Path(os.environ.get("SS14_SESSION_FILE", default_session_path())),
        help="путь к локальному файлу сессии",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    login = sub.add_parser("login", help="войти в SS14 Auth и сохранить токен")
    login.add_argument("--username", help="логин или email; пароль будет запрошен безопасно")
    login.set_defaults(func=cmd_login)

    ping = sub.add_parser("ping", help="проверить сохранённую Auth-сессию")
    ping.set_defaults(func=cmd_ping)

    refresh = sub.add_parser("refresh", help="обновить сохранённый Auth-токен")
    refresh.set_defaults(func=cmd_refresh)

    join_ticket = sub.add_parser(
        "auth-response",
        aliases=["join-ticket"],
        help="ответить на MsgEncryptionRequest и зарегистрировать Auth hash",
        description=(
            "Передай Base64 тело MsgEncryptionRequest или verify token вместе с server public key. "
            "Команда создаёт cryptographic proof и MsgEncryptionResponse body, "
            "но не отправляет UDP-пакет."
        ),
    )
    challenge_source = join_ticket.add_mutually_exclusive_group(required=True)
    challenge_source.add_argument("--challenge-base64", help="Base64 тела MsgEncryptionRequest (можно с начальным false/padding байтом)")
    challenge_source.add_argument("--verify-token", help="Base64 verify token из MsgEncryptionRequest (4 байта)")
    key_source = join_ticket.add_mutually_exclusive_group()
    key_source.add_argument("--server-public-key", help="Base64 Curve25519 public key (нужен, если его нет в challenge)")
    key_source.add_argument("--server-info-url", help="HTTP(S) URL сервера; public key будет прочитан из GET /info")
    join_ticket.set_defaults(func=cmd_join_ticket)

    logout = sub.add_parser("logout", help="отозвать токен и удалить локальную сессию")
    logout.set_defaults(func=cmd_logout)

    connect = sub.add_parser("connect", help="передать ss14:// URI установленному игровому лаунчеру")
    connect.add_argument("server_uri", help="например ss14://game.example.org:1212")
    connect.set_defaults(func=cmd_connect)

    server = sub.add_parser("server-info", help="получить публичные /status и /info игрового сервера")
    server.add_argument("server_url", help="HTTP(S)-адрес Status API, обычно тот же порт, что и UDP game port")
    server.set_defaults(func=cmd_server_info)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.auth_url is None:
        args.auth_url = os.environ.get("SS14_AUTH_URL")
    if not args.auth_url:
        args.auth_url = DEFAULT_AUTH_URL
    try:
        return int(args.func(args))
    except (SS14Error, ProtocolError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nОтменено.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
