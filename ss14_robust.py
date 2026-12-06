"""Post-login RobustToolbox message routing and serializer handshake.

This module implements the first protocol layer after MsgLoginSuccess:
- Robust network-message ID/string-table bootstrap (MsgStringTableEntries)
- mapped-string serializer handshake (MsgMapStr* messages)
- Lidgren transfer-subsystem init acknowledgement

It deliberately does not pretend to deserialize arbitrary Robust NetSerializer
payloads or entity state. Those are versioned against the server's content build.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import os
import struct
import tempfile
import inspect
import uuid
import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from ss14_lidgren import LidgrenError, LidgrenSession
from ss14_wire import BitReader, BitWriter, WireError


class RobustProtocolError(ConnectionError):
    """Malformed or unsupported RobustToolbox post-login protocol message."""


class ZstdUnavailableError(RobustProtocolError):
    """No usable Zstandard implementation is available on this machine."""


class TransferUnavailableError(RobustProtocolError):
    """The server negotiated a transfer transport unavailable to this client."""


@dataclass(frozen=True, slots=True)
class NetMessage:
    message_type: int
    message_id: int
    name: str
    body: bytes


@dataclass(frozen=True, slots=True)
class TransferInit:
    http_endpoint: str | None = None
    http_key: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    string_table: dict[int, str]
    mapped_strings: tuple[str, ...]
    mapping_hash: bytes
    transfer: TransferInit
    from_cache: bool


class RobustStringTable:
    """RobustToolbox byte-sized net message name lookup table.

    ID zero is reserved for MsgStringTableEntries so a fresh client can decode
    the very first application-level packet after the login exchange.
    """

    def __init__(self) -> None:
        self._by_id: dict[int, str] = {0: "MsgStringTableEntries"}
        self._by_name: dict[str, int] = {"MsgStringTableEntries": 0}

    @property
    def entries(self) -> dict[int, str]:
        return dict(self._by_id)

    def resolve(self, message_id: int) -> str | None:
        return self._by_id.get(message_id)

    def id_for(self, name: str) -> int:
        try:
            return self._by_name[name]
        except KeyError as exc:
            raise RobustProtocolError(f"server string table has no message named {name}") from exc

    def update(self, entries: list[tuple[int, str]]) -> None:
        for message_id, name in entries:
            if not 0 <= message_id <= 255:
                # NetManager only caches IDs which fit in the one-byte packet prefix.
                continue
            old_name = self._by_id.get(message_id)
            if old_name is not None:
                self._by_name.pop(old_name, None)
            old_id = self._by_name.get(name)
            if old_id is not None and old_id != message_id:
                self._by_id.pop(old_id, None)
            self._by_id[message_id] = name
            self._by_name[name] = message_id

    def decode(self, lidgren_type: int, payload: bytes) -> NetMessage:
        if not payload:
            raise RobustProtocolError("Robust net message payload is empty")
        message_id = payload[0]
        name = self.resolve(message_id)
        if name is None:
            raise RobustProtocolError(f"unknown Robust net message ID {message_id}")
        return NetMessage(lidgren_type, message_id, name, payload[1:])


def decode_string_table_entries(body: bytes, *, max_entries: int = 65536) -> list[tuple[int, str]]:
    """Decode MsgStringTableEntries: uint32 count + (zigzag id, UTF-8 string)."""
    if len(body) < 4:
        raise WireError("MsgStringTableEntries is missing its uint32 entry count")
    count = struct.unpack_from("<I", body, 0)[0]
    if count > max_entries:
        raise WireError(f"MsgStringTableEntries declares too many entries: {count}")
    reader = BitReader(body[4:])
    output: list[tuple[int, str]] = []
    for _ in range(count):
        message_id = reader.read_varint32()
        name = reader.read_string(max_bytes=1024)
        output.append((message_id, name))
    if reader.remaining_bytes():
        raise WireError("MsgStringTableEntries contains trailing bytes")
    return output


def encode_string_table_entries(entries: list[tuple[int, str]]) -> bytes:
    """Test/helper encoder matching MsgStringTableEntries.WriteToBuffer."""
    writer = BitWriter()
    writer.write_bytes(struct.pack("<I", len(entries)))
    for message_id, name in entries:
        writer.write_varint32(message_id)
        writer.write_string(name)
    return writer.finish()


def decode_map_string_hash(body: bytes) -> bytes:
    reader = BitReader(body)
    length = reader.read_varint32()
    if length < 0 or length > 64:
        raise WireError(f"mapped-string hash length out of range: {length}")
    digest = reader.read_bytes(length)
    if reader.remaining_bytes():
        raise WireError("MsgMapStrServerHandshake contains trailing bytes")
    if length not in (16, 32, 64):
        raise WireError(f"unexpected mapped-string hash length: {length}")
    return digest


def encode_map_string_client_handshake(needs_strings: bool) -> bytes:
    writer = BitWriter()
    writer.write_bit(needs_strings)
    return writer.finish()


def decode_map_strings_package(body: bytes, *, max_package_bytes: int = 64 * 1024 * 1024) -> bytes:
    reader = BitReader(body)
    size = reader.read_varint32()
    if size < 0 or size > max_package_bytes:
        raise WireError(f"mapped-string package size out of range: {size}")
    package = reader.read_bytes(size)
    if reader.remaining_bytes():
        raise WireError("MsgMapStrStrings contains trailing bytes")
    return package


def decode_transfer_init(body: bytes) -> TransferInit:
    reader = BitReader(body)
    http_available = reader.read_bit()
    if not http_available:
        return TransferInit()
    reader.align_byte()
    endpoint = reader.read_string(max_bytes=4096)
    key = reader.read_bytes(32)
    if not endpoint.startswith(("ws://", "wss://", "http://", "https://")):
        raise WireError("MsgTransferInit has an invalid transfer endpoint")
    return TransferInit(endpoint, key)


def encode_transfer_init_ack() -> bytes:
    return b""  # MsgTransferAckInit has an empty body.


def _read_varuint32(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(5):
        if offset >= len(data):
            raise RobustProtocolError("mapped-string package ended inside an integer")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if value > 0xFFFFFFFF:
                raise RobustProtocolError("mapped-string integer overflow")
            return value, offset
        shift += 7
    raise RobustProtocolError("mapped-string integer is too long")


def decode_mapped_strings_raw(raw: bytes, *, max_strings: int = 2_000_000) -> tuple[str, ...]:
    """Decode NetSerializer primitive-encoded UTF-8 string package contents."""
    count, offset = _read_varuint32(raw, 0)
    if count > max_strings:
        raise RobustProtocolError(f"mapped-string package declares too many strings: {count}")
    strings: list[str] = []
    for _ in range(count):
        length, offset = _read_varuint32(raw, offset)
        if length > 4096 or offset + length > len(raw):
            raise RobustProtocolError("invalid mapped-string entry length")
        try:
            strings.append(raw[offset:offset + length].decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise RobustProtocolError("mapped-string package contains invalid UTF-8") from exc
        offset += length
    if offset != len(raw):
        raise RobustProtocolError("mapped-string package contains trailing decompressed data")
    return tuple(strings)


def _zstd_decompress(package: bytes, *, max_output: int = 128 * 1024 * 1024) -> bytes:
    if not package:
        raise RobustProtocolError("mapped-string Zstandard package is empty")
    try:
        import zstandard  # type: ignore[import-not-found]
    except ImportError:
        zstandard = None
    if zstandard is not None:
        try:
            raw = zstandard.ZstdDecompressor().decompress(package, max_output_size=max_output)
        except Exception as exc:
            raise RobustProtocolError(f"cannot decompress mapped-string package: {exc}") from exc
        if len(raw) > max_output:
            raise RobustProtocolError("decompressed mapped-string package exceeds safety limit")
        return raw

    library_name = ctypes.util.find_library("zstd")
    if not library_name:
        raise ZstdUnavailableError(
            "Zstandard decompression requires PyPI package 'zstandard' or system libzstd"
        )
    try:
        lib = ctypes.CDLL(library_name)
        lib.ZSTD_getFrameContentSize.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
        lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
        lib.ZSTD_decompressBound.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
        lib.ZSTD_decompressBound.restype = ctypes.c_ulonglong
        lib.ZSTD_decompress.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)
        lib.ZSTD_decompress.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = (ctypes.c_size_t,)
        lib.ZSTD_isError.restype = ctypes.c_uint
        lib.ZSTD_getErrorName.argtypes = (ctypes.c_size_t,)
        lib.ZSTD_getErrorName.restype = ctypes.c_char_p
        src = ctypes.create_string_buffer(package)
        content_size = int(lib.ZSTD_getFrameContentSize(src, len(package)))
        unknown = 0xFFFFFFFFFFFFFFFE
        error = 0xFFFFFFFFFFFFFFFF
        capacity = content_size if content_size not in (unknown, error) else int(lib.ZSTD_decompressBound(src, len(package)))
        if capacity <= 0 or capacity > max_output:
            raise RobustProtocolError(f"unsafe Zstandard decompression bound: {capacity}")
        dst = ctypes.create_string_buffer(capacity)
        result = int(lib.ZSTD_decompress(dst, capacity, src, len(package)))
        if lib.ZSTD_isError(result):
            reason = lib.ZSTD_getErrorName(result).decode("utf-8", errors="replace")
            raise RobustProtocolError(f"Zstandard decompression failed: {reason}")
        return dst.raw[:result]
    except RobustProtocolError:
        raise
    except (AttributeError, OSError, ValueError) as exc:
        raise ZstdUnavailableError(f"cannot use system libzstd: {exc}") from exc


def verify_mapped_string_package(package: bytes, expected_hash: bytes) -> tuple[str, ...]:
    """Verify Zstd package with BLAKE2b-256 and parse mapped strings."""
    if len(expected_hash) != 32:
        raise RobustProtocolError("RobustToolbox mapped-string hash must be 32 bytes")
    raw = _zstd_decompress(package)
    actual = hashlib.blake2b(raw, digest_size=32).digest()
    if actual != expected_hash:
        raise RobustProtocolError(
            "mapped-string package hash mismatch: "
            f"expected {expected_hash.hex()}, got {actual.hex()}"
        )
    return decode_mapped_strings_raw(raw)


class MappedStringCache:
    """Hash-addressed mapped-string package cache with verification on read."""

    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(directory).expanduser() if directory else Path.home() / ".cache" / "ss14-bot" / "strings"

    def _path(self, digest: bytes) -> Path:
        safe = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        return self.directory / f"strings-{safe}.zst"

    def load(self, digest: bytes) -> tuple[bytes, tuple[str, ...]] | None:
        path = self._path(digest)
        try:
            package = path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RobustProtocolError(f"cannot read mapped-string cache {path}: {exc}") from exc
        try:
            strings = verify_mapped_string_package(package, digest)
        except ZstdUnavailableError:
            # Missing optional decompressor is an environment issue, not cache corruption.
            raise
        except RobustProtocolError:
            # A corrupt/stale cache is not fatal: request a fresh mapping.
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            return None
        return package, strings

    def store(self, digest: bytes, package: bytes) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self._path(digest)
        fd, temp_name = tempfile.mkstemp(prefix=".strings-", dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(package)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, target)
        finally:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass


class TransferWebSocket:
    """Held-open WebSocket transport channel used by Robust transfer setup.

    This wrapper preserves incoming binary transfer frames for a future resource
    transfer parser. It does not yet decode Robust's chunked transfer envelope.
    """

    def __init__(self, websocket: Any) -> None:
        self.websocket = websocket
        self.incoming: asyncio.Queue[bytes | Exception | None] = asyncio.Queue()
        self._reader_task = asyncio.create_task(self._read_loop(), name="ss14-transfer-ws")

    async def _read_loop(self) -> None:
        try:
            async for frame in self.websocket:
                if not isinstance(frame, (bytes, bytearray, memoryview)):
                    raise RobustProtocolError("Robust transfer WebSocket sent a non-binary frame")
                await self.incoming.put(bytes(frame))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self.incoming.put(exc)
        finally:
            await self.incoming.put(None)

    async def receive(self, timeout: float | None = None) -> bytes:
        try:
            item = await self.incoming.get() if timeout is None else await asyncio.wait_for(self.incoming.get(), timeout)
        except asyncio.TimeoutError as exc:
            raise RobustProtocolError("timed out waiting for transfer WebSocket frame") from exc
        if isinstance(item, Exception):
            raise RobustProtocolError(f"transfer WebSocket failed: {item}") from item
        if item is None:
            raise RobustProtocolError("transfer WebSocket closed")
        return item

    async def close(self) -> None:
        if self._reader_task is not asyncio.current_task():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass
        close = getattr(self.websocket, "close", None)
        if close is not None:
            result = close()
            if inspect.isawaitable(result):
                await result


async def _default_transfer_websocket_connector(endpoint: str, headers: dict[str, str]) -> Any:
    try:
        import websockets  # type: ignore[import-not-found]
    except ImportError as exc:
        raise TransferUnavailableError(
            "This server requires WebSocket transfer; install the optional dependency with "
            "`pip install 'ss14-cli[transfer]'`"
        ) from exc

    # websockets renamed extra_headers to additional_headers in newer releases.
    parameters = inspect.signature(websockets.connect).parameters
    header_argument = "additional_headers" if "additional_headers" in parameters else "extra_headers"
    return await websockets.connect(endpoint, **{header_argument: headers}, max_size=None)


class RobustBootstrapClient:
    """Complete string-table, mapped-string and transfer init after login.

    The caller must pass a LidgrenSession whose NetEncryption is already set
    according to MsgLoginStart's Encrypt flag. Unknown app messages received
    during bootstrap are retained in ``pending_messages`` for the next layer.
    """

    def __init__(
        self,
        *,
        cache: MappedStringCache | None = None,
        timeout: float = 30.0,
        websocket_connector: Callable[[str, dict[str, str]], Awaitable[Any]] | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.cache = cache or MappedStringCache()
        self.timeout = timeout
        self.websocket_connector = websocket_connector or _default_transfer_websocket_connector
        self.string_table = RobustStringTable()
        self.pending_messages: list[NetMessage] = []
        self.transfer_socket: TransferWebSocket | None = None

    async def run(
        self,
        session: LidgrenSession,
        *,
        user_id: uuid.UUID | str | None = None,
    ) -> BootstrapResult:
        mapping_hash: bytes | None = None
        mapped_strings: tuple[str, ...] = ()
        map_request_sent = False
        string_ready = False
        transfer_ready = False
        from_cache = False
        transfer = TransferInit()

        try:
            while not (string_ready and transfer_ready):
                lidgren_type, payload = await session.receive_message(timeout=self.timeout)
                message = self.string_table.decode(lidgren_type, payload)
                if message.name == "MsgStringTableEntries":
                    entries = decode_string_table_entries(message.body)
                    self.string_table.update(entries)
                    continue

                if message.name == "MsgMapStrServerHandshake":
                    if mapping_hash is not None:
                        raise RobustProtocolError("server sent duplicate MsgMapStrServerHandshake")
                    mapping_hash = decode_map_string_hash(message.body)
                    cached = self.cache.load(mapping_hash)
                    if cached is not None:
                        _package, mapped_strings = cached
                        from_cache = True
                        await self._send_string_handshake(session, needs_strings=False)
                        string_ready = True
                    else:
                        if map_request_sent:
                            raise RobustProtocolError("mapped-string package was requested twice")
                        map_request_sent = True
                        await self._send_string_handshake(session, needs_strings=True)
                    continue

                if message.name == "MsgMapStrStrings":
                    if mapping_hash is None or not map_request_sent:
                        raise RobustProtocolError("server sent mapped strings before client requested them")
                    package = decode_map_strings_package(message.body)
                    mapped_strings = verify_mapped_string_package(package, mapping_hash)
                    self.cache.store(mapping_hash, package)
                    await self._send_string_handshake(session, needs_strings=False)
                    string_ready = True
                    continue

                if message.name == "MsgTransferInit":
                    if transfer_ready:
                        raise RobustProtocolError("server sent duplicate MsgTransferInit")
                    transfer = decode_transfer_init(message.body)
                    if transfer.http_endpoint is not None:
                        if user_id is None:
                            raise RobustProtocolError("WebSocket transfer requires the authenticated user ID")
                        assert transfer.http_key is not None
                        headers = {
                            "RT-Key": base64.b64encode(transfer.http_key).decode("ascii"),
                            "RT-UserId": str(user_id),
                        }
                        try:
                            websocket = await self.websocket_connector(transfer.http_endpoint, headers)
                        except Exception as exc:
                            raise RobustProtocolError(f"could not establish transfer WebSocket: {exc}") from exc
                        self.transfer_socket = TransferWebSocket(websocket)
                    else:
                        # The Lidgren transfer implementation waits for this ACK.
                        await self._send_named(
                            session, "MsgTransferAckInit", encode_transfer_init_ack(), ordered=True
                        )
                    transfer_ready = True
                    continue

                self.pending_messages.append(message)

            assert mapping_hash is not None
            return BootstrapResult(
                string_table=self.string_table.entries,
                mapped_strings=mapped_strings,
                mapping_hash=mapping_hash,
                transfer=transfer,
                from_cache=from_cache,
            )
        except (LidgrenError, WireError) as exc:
            await self.close()
            raise RobustProtocolError(str(exc)) from exc
        except BaseException:
            await self.close()
            raise

    async def receive_net_message(self, session: LidgrenSession, *, timeout: float | None = None) -> NetMessage:
        if self.pending_messages:
            return self.pending_messages.pop(0)
        lidgren_type, payload = await session.receive_message(timeout=timeout)
        message = self.string_table.decode(lidgren_type, payload)
        if message.name == "MsgStringTableEntries":
            self.string_table.update(decode_string_table_entries(message.body))
        return message

    async def close(self) -> None:
        if self.transfer_socket is not None:
            await self.transfer_socket.close()
            self.transfer_socket = None

    async def receive_transfer_frame(self, timeout: float | None = None) -> bytes:
        if self.transfer_socket is None:
            raise RobustProtocolError("this server did not negotiate WebSocket transfer")
        return await self.transfer_socket.receive(timeout)

    async def _send_string_handshake(self, session: LidgrenSession, *, needs_strings: bool) -> None:
        await self._send_named(
            session,
            "MsgMapStrClientHandshake",
            encode_map_string_client_handshake(needs_strings),
            ordered=True,
        )

    async def _send_named(self, session: LidgrenSession, name: str, body: bytes, *, ordered: bool) -> None:
        message_id = self.string_table.id_for(name)
        packet = bytes((message_id,)) + body
        if ordered:
            await session.send_reliable_ordered(packet)
        else:
            await session.send_reliable_unordered(packet)
