"""High-level headless SS14 client API for automation and bot plugins.

This layer performs the real UDP/Auth/login/serializer/transfer handshake and
exposes robust message-level operations. It is not yet a full game simulation:
entity state, controls, hand interaction and chat input still require the
content-specific serializers and input message implementations.
"""
from __future__ import annotations

import asyncio
import inspect
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

from ss14_lidgren import LidgrenError, LidgrenUDPClient, LidgrenSession
from ss14_login import AuthCredentials, RobustLoginClient, RobustLoginResult
from ss14_robust import (
    NetMessage,
    RobustBootstrapClient,
    RobustProtocolError,
    BootstrapResult,
)
from ss14_wire import BitReader, BitWriter, WireError
from ss14_entities import EntityWorld, GameState
from ss14_netserializer import NetSerializerGameStateDecoder


class SS14ClientError(ConnectionError):
    """High-level headless client error."""


@dataclass(frozen=True, slots=True)
class PlayerEntry:
    user_id: uuid.UUID
    name: str
    status: int


@dataclass(frozen=True, slots=True)
class PlayerList:
    players: tuple[PlayerEntry, ...]


def decode_player_list(body: bytes, *, max_players: int = 4096) -> PlayerList:
    """Decode RobustToolbox MsgPlayerList (Guid, name, status) records."""
    if len(body) < 4:
        raise WireError("MsgPlayerList is missing its player count")
    count = struct.unpack_from("<i", body, 0)[0]
    if count < 0 or count > max_players:
        raise WireError(f"MsgPlayerList player count out of range: {count}")
    reader = BitReader(body[4:])
    players: list[PlayerEntry] = []
    for _ in range(count):
        user_id = uuid.UUID(bytes_le=reader.read_bytes(16))
        name = reader.read_string(max_bytes=256)
        status = reader.read_bytes(1)[0]
        players.append(PlayerEntry(user_id, name, status))
    if reader.remaining_bytes():
        raise WireError("MsgPlayerList contains trailing data")
    return PlayerList(tuple(players))


def encode_console_command(command: str) -> bytes:
    """Encode MsgConCmd body. The command itself is sent to server policy."""
    text = command.strip()
    if text.startswith("/"):
        text = text[1:]
    if not text:
        raise ValueError("command must not be empty")
    if len(text.encode("utf-8")) > 2048:
        raise ValueError("command is too long")
    writer = BitWriter()
    writer.write_string(text)
    return writer.finish()


EventHandler = Callable[..., Any | Awaitable[Any]]


class SS14HeadlessClient:
    """Mineflayer-inspired asynchronous SS14 client SDK.

    ``connect()`` returns after RobustToolbox has completed both the mapped
    string serializer handshake and transfer initialization. It does NOT mean
    that a local player entity has spawned into the round yet.

    When the pinned Fobos manifest is present at data/fobos/netserializer-map.json
    (or supplied as netserializer_manifest), MsgState packets are decoded into
    GameState and applied to entity_world. The mapped-string table comes from
    the completed bootstrap handshake.
    """

    def __init__(
        self,
        credentials: AuthCredentials,
        *,
        login_timeout: float = 20.0,
        bootstrap_timeout: float = 60.0,
        cache_dir: str | None = None,
        netserializer_manifest: str | Path | Mapping[str, Any] | None = None,
        require_fobos_pin: bool = True,
        allow_hwid: bool = False,
    ) -> None:
        self.credentials = credentials
        self.login_timeout = login_timeout
        self.bootstrap_timeout = bootstrap_timeout
        self.cache_dir = cache_dir
        default_manifest = Path(__file__).resolve().parent / "data" / "fobos" / "netserializer-map.json"
        self.netserializer_manifest = netserializer_manifest
        if self.netserializer_manifest is None and default_manifest.is_file():
            self.netserializer_manifest = default_manifest
        self.require_fobos_pin = require_fobos_pin
        self.allow_hwid = allow_hwid
        self.state_decoder: NetSerializerGameStateDecoder | None = None
        self.entity_world = EntityWorld()
        self.events: dict[str, list[EventHandler]] = {}
        self.client: LidgrenUDPClient | None = None
        self.session: LidgrenSession | None = None
        self.login_result: RobustLoginResult | None = None
        self.bootstrap_result: BootstrapResult | None = None
        self.bootstrap: RobustBootstrapClient | None = None
        self.host: str | None = None
        self.port: int | None = None
        self.connected = False
        self._receive_task: asyncio.Task[None] | None = None
        self._receive_queue: asyncio.Queue[NetMessage | PlayerList | GameState | None] = asyncio.Queue()

    def on(self, event: str, callback: EventHandler) -> Callable[[], None]:
        self.events.setdefault(event, []).append(callback)

        def remove() -> None:
            callbacks = self.events.get(event, [])
            if callback in callbacks:
                callbacks.remove(callback)
        return remove

    async def emit(self, event: str, **data: Any) -> None:
        for callback in tuple(self.events.get(event, ())) + tuple(self.events.get("*", ())):
            try:
                result = callback(**data)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                # User plugin exceptions must not break the network pump.
                import logging
                logging.getLogger("ss14-client").exception("handler failed for event %s", event)

    async def connect(
        self,
        host: str,
        port: int = 1212,
        *,
        username: str,
        server_info_url: str | None = None,
    ) -> BootstrapResult:
        if self.connected or self.session is not None:
            raise SS14ClientError("client is already connected")
        while not self._receive_queue.empty():
            self._receive_queue.get_nowait()
        if not host or not username:
            raise ValueError("host and username are required")
        self.host, self.port = host, port
        self.client = LidgrenUDPClient(timeout=self.login_timeout)
        await self.emit("connecting", host=host, port=port)
        try:
            self.session = await self.client.connect(host, port)
            await self.emit("transport_connected", remote_id=self.session.remote_unique_id)

            self.login_result = await RobustLoginClient(timeout=self.login_timeout).login(
                self.session,
                self.credentials,
                username,
                server_info_url=server_info_url,
                allow_hwid=self.allow_hwid,
            )
            await self.emit(
                "authenticated",
                username=self.login_result.login.username,
                user_id=self.login_result.login.user_id,
            )

            from ss14_robust import MappedStringCache
            cache = MappedStringCache(self.cache_dir) if self.cache_dir else None
            self.bootstrap = RobustBootstrapClient(
                cache=cache,
                timeout=self.bootstrap_timeout,
            )
            self.bootstrap_result = await self.bootstrap.run(
                self.session,
                user_id=self.login_result.login.user_id,
            )
            self.entity_world.reset()
            self.entity_world.set_local_user_id(self.login_result.login.user_id)
            self.state_decoder = None
            if self.netserializer_manifest is not None:
                self.state_decoder = NetSerializerGameStateDecoder(
                    self.netserializer_manifest,
                    mapped_strings=self.bootstrap_result.mapped_strings,
                    require_fobos_pin=self.require_fobos_pin,
                )
            self.connected = True
            self._receive_task = asyncio.create_task(
                self._receive_loop(), name="ss14-client-events"
            )
            await self.emit(
                "connected",
                login=self.login_result.login,
                mapped_string_count=len(self.bootstrap_result.mapped_strings),
                mapping_from_cache=self.bootstrap_result.from_cache,
                transfer_endpoint=self.bootstrap_result.transfer.http_endpoint,
            )
            return self.bootstrap_result
        except asyncio.CancelledError:
            await self.close("Connection attempt cancelled")
            raise
        except Exception as exc:
            await self.emit("error", error=exc)
            await self.close()
            if isinstance(exc, (LidgrenError, RobustProtocolError, SS14ClientError)):
                raise
            raise SS14ClientError(str(exc)) from exc

    async def send_net_message(
        self,
        name: str,
        body: bytes = b"",
        *,
        delivery: str = "unordered",
    ) -> int:
        self._require_connected()
        assert self.session is not None and self.bootstrap is not None
        message_id = self.bootstrap.string_table.id_for(name)
        payload = bytes((message_id,)) + body
        if delivery == "ordered":
            return await self.session.send_reliable_ordered(payload)
        if delivery == "unordered":
            return await self.session.send_reliable_unordered(payload)
        if delivery == "unreliable":
            return await self.session.send_unreliable(payload)
        raise ValueError("delivery must be 'ordered', 'unordered', or 'unreliable'")

    async def request_player_list(self) -> None:
        """Request the server's player list (MsgPlayerListReq, Core group)."""
        await self.send_net_message("MsgPlayerListReq", b"", delivery="unordered")

    async def get_player_list(self, timeout: float = 15.0) -> PlayerList:
        """Request and return the next MsgPlayerList response."""
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        await self.request_player_list()
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise SS14ClientError("timed out waiting for MsgPlayerList")
            result = await self.receive(timeout=remaining)
            if isinstance(result, PlayerList):
                return result

    async def send_console_command(self, command: str) -> None:
        """Send MsgConCmd. Execution still depends on server permissions."""
        await self.send_net_message(
            "MsgConCmd",
            encode_console_command(command),
            delivery="unordered",
        )

    async def receive(self, timeout: float | None = None) -> NetMessage | PlayerList | GameState:
        """Return the next decoded app message or a normalized GameState."""
        if not self.connected and self._receive_queue.empty():
            raise SS14ClientError("client is not connected")
        try:
            item = await self._receive_queue.get() if timeout is None else await asyncio.wait_for(
                self._receive_queue.get(), timeout
            )
        except asyncio.TimeoutError as exc:
            raise SS14ClientError("timed out waiting for an application message") from exc
        if item is None:
            raise SS14ClientError("server connection was closed")
        return item

    async def _receive_loop(self) -> None:
        assert self.session is not None and self.bootstrap is not None
        while self.connected:
            message: NetMessage | None = None
            try:
                message = await self.bootstrap.receive_net_message(self.session)
                if message.name == "MsgPlayerList":
                    result: NetMessage | PlayerList | GameState = decode_player_list(message.body)
                    await self._receive_queue.put(result)
                    await self.emit("player_list", players=result.players)
                elif message.name == "MsgState" and self.state_decoder is not None:
                    # Expose the decrypted MsgState body to opt-in diagnostics.
                    # Consumers must treat captures as potentially sensitive game data.
                    await self.emit("msg_state_packet", body=message.body)
                    state = self.state_decoder.decode_msg_state(message.body)
                    applied = self.entity_world.apply(state)
                    # RobustToolbox ACKs an entity state only after it has
                    # been accepted/applied. MsgStateAck is an Entity-group
                    # message and therefore uses Lidgren Unreliable delivery.
                    await self.send_net_message(
                        "MsgStateAck",
                        struct.pack("<I", state.to_sequence),
                        delivery="unreliable",
                    )
                    result = state
                    await self._receive_queue.put(result)
                    await self.emit(
                        "game_state",
                        state=state,
                        apply_result=applied,
                        world=self.entity_world,
                    )
                    await self.emit("state_applied", result=applied, world=self.entity_world)
                else:
                    result = message
                    await self._receive_queue.put(result)
                    await self.emit("message", message=message)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if self.connected:
                    await self.emit(
                        "error",
                        error=exc,
                        phase="receive_loop",
                        message_name=message.name if message is not None else None,
                        message_type=message.message_type if message is not None else None,
                        message_id=message.message_id if message is not None else None,
                        message_body_bytes=len(message.body) if message is not None else None,
                    )
                    self.connected = False
                    await self.emit("disconnect", reason=str(exc))
                    await self._receive_queue.put(None)
                return

    async def wait_for(self, event: str, *, timeout: float | None = None) -> dict[str, Any]:
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()

        def handler(**data: Any) -> None:
            if not future.done():
                future.set_result(data)

        remove = self.on(event, handler)
        try:
            return await asyncio.wait_for(future, timeout) if timeout is not None else await future
        finally:
            remove()

    async def receive_transfer_frame(self, timeout: float | None = None) -> bytes:
        if self.bootstrap is None:
            raise SS14ClientError("transfer subsystem is not initialized")
        return await self.bootstrap.receive_transfer_frame(timeout)

    async def close(self, reason: str = "Client closing") -> None:
        self.connected = False
        if self._receive_task is not None:
            if self._receive_task is not asyncio.current_task():
                self._receive_task.cancel()
                try:
                    await self._receive_task
                except asyncio.CancelledError:
                    pass
            self._receive_task = None
        if self.bootstrap is not None:
            try:
                await self.bootstrap.close()
            except Exception:
                import logging
                logging.getLogger("ss14-client").exception("failed to close transfer websocket")
        if self.session is not None:
            try:
                self.session.disconnect(reason)
            except Exception:
                self.session.close()
        elif self.client is not None:
            self.client.close()
        self.session = None
        self.client = None
        self.login_result = None
        self.state_decoder = None
        self.entity_world.reset()
        self._receive_queue.put_nowait(None)
        self.bootstrap_result = None
        self.bootstrap = None
        await self.emit("disconnected", reason=reason)

    def _require_connected(self) -> None:
        if not self.connected or self.session is None or self.bootstrap is None:
            raise SS14ClientError("RobustToolbox bootstrap is not complete")
