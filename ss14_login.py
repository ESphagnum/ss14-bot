"""Authenticated RobustToolbox pre-game login over an established Lidgren session.

This module stops at MsgLoginSuccess. It does not complete the string-table,
serializer, resource, or entity bootstrap required for a spawned player.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import Request, urlopen

from ss14_crypto import NetEncryption
from ss14_protocol import (
    ProtocolError,
    build_msg_encryption_response,
    make_auth_hash,
    parse_msg_encryption_request,
    seal_auth_material,
)
from ss14_wire import (
    LoginSuccess,
    WireError,
    decode_msg_login_success,
    encode_msg_login_start_payload,
)
from ss14_lidgren import LidgrenError, LidgrenSession
from ss14_hwid import HWIDError, get_robust_hwid

DEFAULT_AUTH_URL = "https://auth.spacestation14.com"


class RobustLoginError(ConnectionError):
    """The RobustToolbox login exchange failed or was rejected."""


@dataclass(frozen=True, slots=True)
class AuthCredentials:
    token: str = field(repr=False)
    user_id: str
    auth_url: str = DEFAULT_AUTH_URL

    @classmethod
    def from_file(cls, path: str | Path | None = None) -> "AuthCredentials":
        if path is None:
            from ss14_cli import default_session_path
            resolved = default_session_path()
        else:
            resolved = Path(path).expanduser()
        try:
            data = json.loads(resolved.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise RobustLoginError(
                f"Auth session file not found: {resolved}. Run `python ss14_cli.py login` first."
            ) from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise RobustLoginError(f"Cannot read Auth session file {resolved}: {exc}") from exc
        if not isinstance(data, dict):
            raise RobustLoginError("Auth session file must contain a JSON object")
        token = data.get("token")
        user_id = data.get("user_id")
        auth_url = data.get("auth_url") or DEFAULT_AUTH_URL
        if not isinstance(token, str) or not token:
            raise RobustLoginError("Auth session file does not contain a token")
        if not isinstance(user_id, str) or not user_id:
            raise RobustLoginError("Auth session file does not contain user_id; log in again")
        if not isinstance(auth_url, str) or not auth_url.startswith(("http://", "https://")):
            raise RobustLoginError("Auth session file contains an invalid auth_url")
        return cls(token=token, user_id=user_id, auth_url=auth_url.rstrip("/"))


@dataclass(frozen=True, slots=True)
class RobustLoginResult:
    login: LoginSuccess
    shared_secret: bytes = field(repr=False)
    encryption: NetEncryption = field(repr=False)
    server_requested_hwid: bool


def _http_json(method: str, url: str, *, payload: dict[str, Any] | None = None,
               headers: dict[str, str] | None = None, timeout: float = 15.0) -> tuple[int, Any]:
    request_headers = {"Accept": "application/json", "User-Agent": "ss14-headless-bot/0.5"}
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(url, data=body, headers=request_headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, _decode_json(raw)
    except HTTPError as exc:
        return exc.code, _decode_json(exc.read())
    except (URLError, TimeoutError, OSError) as exc:
        raise RobustLoginError(f"HTTP request failed for {url}: {getattr(exc, 'reason', exc)}") from exc


def _decode_json(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw.decode("utf-8", errors="replace")


def _get_server_public_key(server_info_url: str, timeout: float) -> bytes:
    base = server_info_url.rstrip("/") + "/"
    status, data = _http_json("GET", urljoin(base, "info"), timeout=timeout)
    if status != 200 or not isinstance(data, dict):
        raise RobustLoginError(f"Server /info returned HTTP {status}")
    auth = data.get("auth") or data.get("Auth") or {}
    if not isinstance(auth, dict):
        raise RobustLoginError("Server /info does not contain a valid auth object")
    encoded = auth.get("public_key") or auth.get("publicKey") or auth.get("PublicKey")
    if not isinstance(encoded, str) or not encoded:
        raise RobustLoginError("Server /info is missing auth.public_key")
    try:
        key = base64.b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4), validate=True)
    except ValueError as exc:
        raise RobustLoginError("Server /info returned an invalid Base64 public key") from exc
    if len(key) != 32:
        raise RobustLoginError(f"Server public key must be 32 bytes, got {len(key)}")
    return key


def _register_join_hash(
    credentials: AuthCredentials,
    digest: bytes,
    timeout: float,
    modern_hwid: bytes | None = None,
) -> None:
    url = credentials.auth_url.rstrip("/") + "/api/session/join"
    payload = {
        "hash": base64.b64encode(digest).decode("ascii"),
        "hwid": (
            base64.b64encode(modern_hwid).decode("ascii")
            if modern_hwid is not None else None
        ),
    }
    status, data = _http_json(
        "POST", url, payload=payload,
        headers={"Authorization": f"SS14Auth {credentials.token}"}, timeout=timeout,
    )
    if not 200 <= status < 300:
        detail = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
        raise RobustLoginError(f"Auth /api/session/join rejected the session (HTTP {status}): {detail}")


class RobustLoginClient:
    """Perform the authenticated login challenge and parse MsgLoginSuccess."""

    def __init__(self, *, timeout: float = 15.0, encrypt: bool = True) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = timeout
        self.encrypt = encrypt

    async def login(
        self,
        session: LidgrenSession,
        credentials: AuthCredentials,
        username: str,
        *,
        server_info_url: str | None = None,
        allow_hwid: bool = False,
    ) -> RobustLoginResult:
        if not username:
            raise ValueError("username is required")

        try:
            login_start, login_start_bits = encode_msg_login_start_payload(
                username, can_auth=True, need_pub_key=True, encrypt=self.encrypt
            )
            await session.send_reliable_ordered(login_start, payload_bits=login_start_bits)
            message_type, challenge_body = await session.receive_message(timeout=self.timeout)
            if message_type != 67:
                raise RobustLoginError(
                    f"Expected ReliableOrdered/Core challenge (67), got Lidgren message type {message_type}"
                )

            verify_token, server_public_key, want_hwid = parse_msg_encryption_request(challenge_body)
            if not server_public_key:
                if not server_info_url:
                    raise RobustLoginError(
                        "Challenge omitted the public key. Set server_info_url to the server's HTTP /info base URL."
                    )
                server_public_key = await asyncio.to_thread(
                    _get_server_public_key, server_info_url, self.timeout
                )
            if len(server_public_key) != 32:
                raise RobustLoginError("The challenge server public key is not 32 bytes")

            legacy_hwid = b""
            modern_hwid: bytes | None = None
            if want_hwid:
                if not allow_hwid:
                    raise RobustLoginError(
                        "Server requires HWID identifiers. Explicitly enable HWID sharing "
                        "with allow_hwid=True (or the diagnostic probe's --allow-hwid flag)."
                    )
                try:
                    hwid = get_robust_hwid()
                except HWIDError as exc:
                    raise RobustLoginError(f"Cannot provide the requested HWID: {exc}") from exc
                legacy_hwid = hwid.legacy
                modern_hwid = hwid.modern

            shared_secret = os.urandom(32)
            auth_hash = make_auth_hash(shared_secret, server_public_key)
            sealed_data = seal_auth_material(shared_secret, verify_token, server_public_key)
            response_body = build_msg_encryption_response(
                credentials.user_id,
                sealed_data,
                legacy_hwid=legacy_hwid,
            )

            # Complete the Auth API round-trip without blocking the asyncio loop.
            await asyncio.to_thread(
                _register_join_hash,
                credentials,
                auth_hash,
                self.timeout,
                modern_hwid,
            )

            encryption = NetEncryption(shared_secret, is_server=False)
            # Enable inbound decryption before the response is sent: the server
            # may send LoginSuccess before its ACK for MsgEncryptionResponse.
            # That response itself remains plaintext; subsequent user messages
            # are automatically encrypted/decrypted by the Lidgren session.
            if self.encrypt:
                session.encryption = encryption
            await session.send_reliable_ordered(response_body, encrypt=False)
            message_type, login_success_body = await session.receive_message(timeout=self.timeout)
            if message_type != 67:
                raise RobustLoginError(
                    f"Expected encrypted MsgLoginSuccess on Core channel 67, got message type {message_type}"
                )
            try:
                login_success = decode_msg_login_success(login_success_body)
            except (ValueError, WireError) as exc:
                raise RobustLoginError(f"Could not decode MsgLoginSuccess: {exc}") from exc
            return RobustLoginResult(
                login=login_success,
                shared_secret=shared_secret,
                encryption=encryption,
                server_requested_hwid=want_hwid,
            )
        except (ProtocolError, WireError, LidgrenError) as exc:
            if isinstance(exc, RobustLoginError):
                raise
            raise RobustLoginError(str(exc)) from exc
