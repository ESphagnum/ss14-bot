"""Mineflayer-inspired, event-driven SS14 bot framework (transport-agnostic).

The framework deliberately separates bot behavior from RobustToolbox wire I/O.
The current low-level Lidgren client is not yet a complete in-game Transport;
this module provides the event/plugin API and a test-only MockTransport.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Awaitable, Callable, Protocol

log = logging.getLogger("ss14.bot")


class BotState(Enum):
    DISCONNECTED = auto()
    CONNECTING = auto()
    AUTHENTICATING = auto()
    SPAWNING = auto()
    ONLINE = auto()
    CLOSING = auto()
    CLOSED = auto()
    ERROR = auto()


@dataclass(slots=True)
class BotOptions:
    host: str
    port: int = 1212
    username: str = "SS14Bot"
    auth_url: str = "https://auth.spacestation14.com"
    reconnect: bool = True
    reconnect_delay: float = 5.0
    max_reconnect_attempts: int = 0  # 0 = unlimited
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class BotEvent:
    name: str
    data: dict[str, Any] = field(default_factory=dict)


EventHandler = Callable[[BotEvent], Any | Awaitable[Any]]


class EventEmitter:
    def __init__(self) -> None:
        self._handlers: dict[str, list[EventHandler]] = {}

    def on(self, event: str, handler: EventHandler) -> Callable[[], None]:
        self._handlers.setdefault(event, []).append(handler)
        def remove() -> None:
            handlers = self._handlers.get(event, [])
            if handler in handlers:
                handlers.remove(handler)
        return remove

    def once(self, event: str, handler: EventHandler) -> Callable[[], None]:
        remove: Callable[[], None] | None = None
        def wrapper(evt: BotEvent) -> Any:
            if remove is not None:
                remove()
            return handler(evt)
        remove = self.on(event, wrapper)
        return remove

    async def wait_for(
        self,
        event: str,
        *,
        timeout: float | None = None,
        predicate: Callable[[BotEvent], bool] | None = None,
    ) -> BotEvent:
        """Wait for a single event, like Mineflayer's bot.once + Promise."""
        future: asyncio.Future[BotEvent] = asyncio.get_running_loop().create_future()
        def handler(evt: BotEvent) -> None:
            if predicate is not None and not predicate(evt):
                return
            if not future.done():
                future.set_result(evt)
        remove = self.on(event, handler)
        try:
            return await asyncio.wait_for(future, timeout) if timeout is not None else await future
        finally:
            remove()

    async def emit(self, event: str, **data: Any) -> None:
        evt = BotEvent(event, data)
        for handler in tuple(self._handlers.get(event, [])) + tuple(self._handlers.get("*", [])):
            try:
                result = handler(evt)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                log.exception("Ошибка обработчика события %s", event)


class Transport(Protocol):
    """Low-level RobustToolbox connection adapter contract."""
    async def connect(self, options: BotOptions) -> None: ...
    async def authenticate(self) -> None: ...
    async def wait_for_spawn(self) -> None: ...
    async def receive(self) -> BotEvent: ...
    async def send_chat(self, message: str) -> None: ...
    async def send_console_command(self, command: str) -> None: ...
    async def close(self) -> None: ...


class BotPlugin:
    name = "plugin"
    async def on_load(self, bot: "SS14Bot") -> None: pass
    async def on_unload(self, bot: "SS14Bot") -> None: pass


class SS14Bot(EventEmitter):
    """Event-driven bot shell; plugins use bot.chat(), bot.on(), and bot.state."""
    def __init__(self, options: BotOptions, transport: Transport):
        super().__init__()
        self.options = options
        self.transport = transport
        self.state = BotState.DISCONNECTED
        self.plugins: dict[str, BotPlugin] = {}
        self._runner: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        self._send_lock = asyncio.Lock()
        self._end_emitted = False

    async def use(self, plugin: BotPlugin) -> "SS14Bot":
        if plugin.name in self.plugins:
            raise ValueError(f"Плагин {plugin.name!r} уже подключён")
        self.plugins[plugin.name] = plugin
        await plugin.on_load(self)
        await self.emit("plugin_loaded", plugin=plugin.name)
        return self

    async def unuse(self, name: str) -> None:
        plugin = self.plugins.pop(name, None)
        if plugin:
            await plugin.on_unload(self)
            await self.emit("plugin_unloaded", plugin=name)

    async def chat(self, message: str) -> None:
        if self.state is not BotState.ONLINE:
            raise RuntimeError("Бот не находится в игре")
        if not message or len(message) > 500:
            raise ValueError("Сообщение должно содержать 1–500 символов")
        async with self._send_lock:
            await self.transport.send_chat(message)

    async def command(self, command: str) -> None:
        if self.state is not BotState.ONLINE:
            raise RuntimeError("Бот не находится в игре")
        if not command.startswith("/") or len(command) > 500:
            raise ValueError("Ожидается игровая команда, начинающаяся с /")
        async with self._send_lock:
            await self.transport.send_console_command(command)

    async def start(self) -> None:
        """Start in the background and return immediately.

        Await ``bot.wait_for("spawn")`` or ``bot.wait_closed()`` to observe
        lifecycle events. This mirrors Mineflayer's event-driven API better
        than blocking the caller inside the reconnect loop.
        """
        if self._runner and not self._runner.done():
            raise RuntimeError("Бот уже запущен")
        self._stop.clear()
        self._end_emitted = False
        self._runner = asyncio.create_task(self._run(), name="ss14-bot")

    async def wait_closed(self) -> None:
        if self._runner is not None:
            await self._runner

    async def wait_until_online(self, timeout: float | None = None) -> BotEvent:
        if self.state is BotState.ONLINE:
            return BotEvent("spawn")
        return await self.wait_for("spawn", timeout=timeout)

    async def stop(self) -> None:
        self._stop.set()
        if self.state not in (BotState.DISCONNECTED, BotState.CLOSED):
            self.state = BotState.CLOSING
            await self.transport.close()
        if self._runner and self._runner is not asyncio.current_task():
            self._runner.cancel()
            try:
                await self._runner
            except asyncio.CancelledError:
                pass
        self.state = BotState.CLOSED
        await self._emit_end_once()

    async def _emit_end_once(self) -> None:
        if not self._end_emitted:
            self._end_emitted = True
            await self.emit("end")

    async def _run(self) -> None:
        attempts = 0
        while not self._stop.is_set():
            try:
                self.state = BotState.CONNECTING
                await self.emit("connecting", host=self.options.host, port=self.options.port)
                await self.transport.connect(self.options)
                self.state = BotState.AUTHENTICATING
                await self.emit("authenticating")
                await self.transport.authenticate()
                self.state = BotState.SPAWNING
                await self.emit("spawning")
                # Authentication is not the same as spawning: the real
                # adapter must finish the string-table/resource bootstrap and
                # wait until the local player's entity is available.
                await self.transport.wait_for_spawn()
                self.state = BotState.ONLINE
                attempts = 0
                await self.emit("spawn")
                while not self._stop.is_set():
                    event = await self.transport.receive()
                    if event.name in {"disconnect", "connection_lost"}:
                        raise ConnectionError(event.data.get("reason", "Соединение потеряно"))
                    await self.emit(event.name, **event.data)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.state = BotState.ERROR
                await self.emit("error", error=exc)
                await self.transport.close()
                attempts += 1
                limit = self.options.max_reconnect_attempts
                if self._stop.is_set() or not self.options.reconnect or (limit and attempts >= limit):
                    break
                self.state = BotState.DISCONNECTED
                await self.emit("reconnecting", attempt=attempts, delay=self.options.reconnect_delay)
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=self.options.reconnect_delay)
                except asyncio.TimeoutError:
                    continue
        if self.state is not BotState.CLOSED:
            self.state = BotState.DISCONNECTED
            await self._emit_end_once()


class MockTransport:
    """Test/demo transport. It does NOT connect to an actual SS14 server."""
    def __init__(self) -> None:
        self.incoming: asyncio.Queue[BotEvent] = asyncio.Queue()
        self.sent_chat: list[str] = []
        self.sent_commands: list[str] = []
        self.connected = False

    async def connect(self, options: BotOptions) -> None:
        self.connected = True
        await self.incoming.put(BotEvent("debug", {"message": "MockTransport: no real network connection"}))

    async def authenticate(self) -> None:
        if not self.connected:
            raise ConnectionError("mock transport is disconnected")

    async def wait_for_spawn(self) -> None:
        if not self.connected:
            raise ConnectionError("mock transport is disconnected")

    async def receive(self) -> BotEvent:
        return await self.incoming.get()

    async def send_chat(self, message: str) -> None:
        self.sent_chat.append(message)

    async def send_console_command(self, command: str) -> None:
        self.sent_commands.append(command)

    async def close(self) -> None:
        self.connected = False


class ChatLogger(BotPlugin):
    name = "chat-logger"
    async def on_load(self, bot: SS14Bot) -> None:
        bot.on("chat", self._on_chat)
    async def _on_chat(self, event: BotEvent) -> None:
        log.info("[%s] %s", event.data.get("sender", "?"), event.data.get("message", ""))
