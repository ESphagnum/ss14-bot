"""Asyncio implementation of the initial Lidgren UDP connection approval.

Implemented slices: connection approval, ReliableOrdered and
ReliableUnordered data channels, ACK/retry, receive ordering/deduplication,
fragment reassembly, and Ping/Pong keepalive. The full Lidgren transport
(surface such as reliable-sequenced channels, large outbound fragmentation,
MTU discovery and complete congestion/window handling) is not implemented.
"""
from __future__ import annotations

import asyncio
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ss14_wire import (
    WireError,
    decode_lidgren_connect_response,
    decode_lidgren_datagram,
    encode_lidgren_connect,
    encode_lidgren_connection_established,
)


class LidgrenError(ConnectionError):
    pass


class _DatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, queue: asyncio.Queue[tuple[bytes, Any]]) -> None:
        self.queue = queue
        self.transport: asyncio.DatagramTransport | None = None
        self.error: Exception | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if self.queue.full():
            return
        self.queue.put_nowait((bytes(data), addr))

    def error_received(self, exc: Exception) -> None:
        self.error = exc


@dataclass(slots=True)
class LidgrenSession:
    transport: asyncio.DatagramTransport
    incoming: asyncio.Queue[tuple[bytes, Any]]
    remote_addr: Any
    app_identifier: str
    local_unique_id: int
    remote_unique_id: int
    hail: bytes = b""
    connected: bool = True
    _on_close: Callable[[], None] | None = None
    resend_interval: float = 0.235
    _reader_task: asyncio.Task[None] | None = field(default=None, repr=False)
    _messages: asyncio.Queue[tuple[int, bytes]] = field(default_factory=asyncio.Queue, repr=False)
    _pending_acks: dict[tuple[int, int], asyncio.Future[None]] = field(default_factory=dict, repr=False)
    _send_sequences: dict[int, int] = field(default_factory=dict, repr=False)
    _recv_expected: dict[int, int] = field(default_factory=dict, repr=False)
    _recv_held: dict[int, dict[int, tuple[bytes, bool]]] = field(default_factory=dict, repr=False)
    _unordered_expected: dict[int, int] = field(default_factory=dict, repr=False)
    _unordered_seen: dict[int, set[int]] = field(default_factory=dict, repr=False)
    _fragment_groups: dict[tuple[int, int], dict[str, Any]] = field(default_factory=dict, repr=False)
    _send_locks: dict[int, asyncio.Lock] = field(default_factory=dict, repr=False)
    _ping_counter: int = 0
    encryption: Any | None = field(default=None, repr=False)

    def start_reader(self) -> None:
        if self._reader_task is None:
            self._reader_task = asyncio.create_task(self._read_loop(), name="ss14-lidgren-reader")

    async def receive_message(self, timeout: float | None = None) -> tuple[int, bytes]:
        """Receive the next in-order reliable message as (Lidgren type, payload)."""
        self.start_reader()
        try:
            item = await self._messages.get() if timeout is None else await asyncio.wait_for(self._messages.get(), timeout)
        except asyncio.TimeoutError as exc:
            raise LidgrenError("timed out waiting for reliable Lidgren message") from exc
        if item[0] == -1:
            raise LidgrenError(item[1].decode("utf-8", errors="replace"))
        return item

    async def send_unreliable(
        self,
        payload: bytes,
        *,
        encrypt: bool | None = None,
    ) -> int:
        """Send one unreliable, unordered user message (Lidgren type 1).

        This matches RobustToolbox's default delivery for Entity-group
        messages such as MsgStateAck. Unreliable messages have no ACK or
        retransmission; a rolling sequence is included for Lidgren's flow-control ACKs.
        """
        if not self.connected:
            raise LidgrenError("Lidgren session is closed")
        use_encryption = self.encryption is not None if encrypt is None else encrypt
        if use_encryption and self.encryption is None:
            raise LidgrenError("message encryption was requested before NetEncryption was configured")
        wire_payload = self.encryption.encrypt(payload) if use_encryption else bytes(payload)
        sequence = self._send_sequences.get(1, 0)
        self._send_sequences[1] = (sequence + 1) % 1024
        packet = _encode_data_frame(1, sequence, wire_payload)
        self.send_raw_datagram(packet)
        return sequence

    async def send_reliable_ordered(
        self,
        payload: bytes,
        *,
        sequence_channel: int = 0,
        retries: int = 8,
        encrypt: bool | None = None,
        payload_bits: int | None = None,
    ) -> int:
        """Send one reliable-ordered Lidgren message and wait for its ACK.

        This first transport iteration implements the ReliableOrdered family
        (types 67..98), which is the delivery method used by RobustToolbox's
        pre-auth login messages. Messages are sent serially per channel.
        """
        if not self.connected:
            raise LidgrenError("Lidgren session is closed")
        if not 0 <= sequence_channel < 32:
            raise ValueError("sequence_channel must be in 0..31")
        if retries < 1:
            raise ValueError("retries must be positive")
        message_type = 67 + sequence_channel
        lock = self._send_locks.setdefault(message_type, asyncio.Lock())
        async with lock:
            use_encryption = self.encryption is not None if encrypt is None else encrypt
            if use_encryption and self.encryption is None:
                raise LidgrenError("message encryption was requested before NetEncryption was configured")
            if use_encryption and payload_bits is not None:
                raise ValueError("payload_bits cannot be specified for encrypted messages")
            sequence = self._send_sequences.get(message_type, 0)
            self._send_sequences[message_type] = (sequence + 1) % 1024
            loop = asyncio.get_running_loop()
            acked: asyncio.Future[None] = loop.create_future()
            self._pending_acks[(message_type, sequence)] = acked
            wire_payload = self.encryption.encrypt(payload) if use_encryption else payload
            packet = _encode_data_frame(message_type, sequence, wire_payload, payload_bits=payload_bits)
            try:
                for attempt in range(retries):
                    self.send_raw_datagram(packet)
                    try:
                        await asyncio.wait_for(asyncio.shield(acked), self.resend_interval)
                        return sequence
                    except asyncio.TimeoutError:
                        if attempt + 1 == retries:
                            raise LidgrenError(
                                f"no ACK for reliable message type={message_type} sequence={sequence}"
                            )
                raise LidgrenError("reliable message retry limit exceeded")
            finally:
                self._pending_acks.pop((message_type, sequence), None)
                if not acked.done():
                    acked.cancel()

    async def send_reliable_unordered(
        self,
        payload: bytes,
        *,
        retries: int = 8,
        encrypt: bool | None = None,
    ) -> int:
        """Send one reliable-unordered Lidgren message and wait for its ACK.

        RobustToolbox uses this delivery method for Core and Command messages.
        Like the current ordered sender, this deliberately sends serially on
        the channel rather than implementing Lidgren's full 64-slot window.
        """
        if not self.connected:
            raise LidgrenError("Lidgren session is closed")
        if retries < 1:
            raise ValueError("retries must be positive")
        message_type = 34  # NetDeliveryMethod.ReliableUnordered
        lock = self._send_locks.setdefault(message_type, asyncio.Lock())
        async with lock:
            use_encryption = self.encryption is not None if encrypt is None else encrypt
            if use_encryption and self.encryption is None:
                raise LidgrenError("message encryption was requested before NetEncryption was configured")
            sequence = self._send_sequences.get(message_type, 0)
            self._send_sequences[message_type] = (sequence + 1) % 1024
            loop = asyncio.get_running_loop()
            acked: asyncio.Future[None] = loop.create_future()
            self._pending_acks[(message_type, sequence)] = acked
            wire_payload = self.encryption.encrypt(payload) if use_encryption else payload
            packet = _encode_data_frame(message_type, sequence, wire_payload)
            try:
                for attempt in range(retries):
                    self.send_raw_datagram(packet)
                    try:
                        await asyncio.wait_for(asyncio.shield(acked), self.resend_interval)
                        return sequence
                    except asyncio.TimeoutError:
                        if attempt + 1 == retries:
                            raise LidgrenError(
                                f"no ACK for reliable-unordered message sequence={sequence}"
                            )
                raise LidgrenError("reliable-unordered retry limit exceeded")
            finally:
                self._pending_acks.pop((message_type, sequence), None)
                if not acked.done():
                    acked.cancel()

    async def _read_loop(self) -> None:
        try:
            while self.connected:
                try:
                    datagram, sender = await asyncio.wait_for(self.incoming.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    self._ping_counter = (self._ping_counter + 1) & 0xFF
                    self.send_raw_datagram(_encode_library_frame(129, bytes((self._ping_counter,))))
                    continue
                if sender[0] != self.remote_addr[0] or sender[1] != self.remote_addr[1]:
                    continue
                for message in decode_lidgren_datagram(datagram):
                    if message.message_type == 134:  # Acknowledge: triplets (message type, uint16 seq)
                        if len(message.payload) % 3:
                            raise WireError("malformed Lidgren ACK payload")
                        for pos in range(0, len(message.payload), 3):
                            ack_type = message.payload[pos]
                            ack_sequence = struct.unpack_from("<H", message.payload, pos + 1)[0]
                            future = self._pending_acks.get((ack_type, ack_sequence))
                            if future is not None and not future.done():
                                future.set_result(None)
                    elif message.message_type == 129:  # Ping
                        if message.payload:
                            pong = bytes((message.payload[0],)) + struct.pack("<f", time.monotonic())
                            self.send_raw_datagram(_encode_library_frame(130, pong))
                    elif message.message_type == 130:  # Pong; RTT sampling is a later enhancement
                        continue
                    elif message.message_type in (132, 133):  # duplicate handshake library messages
                        continue
                    elif message.message_type == 135:
                        raise LidgrenError(_decode_disconnect_reason(message.payload))
                    elif message.message_type == 34:  # ReliableUnordered
                        self._send_ack(message.message_type, message.sequence)
                        # Robust encrypts the complete message before Lidgren fragments it.
                        # Reassemble first, then decrypt the reconstructed payload.
                        self._accept_unordered(
                            message.message_type, message.sequence, message.payload, message.fragmented
                        )
                    elif 67 <= message.message_type <= 98:  # ReliableOrdered channels
                        self._send_ack(message.message_type, message.sequence)
                        self._accept_ordered(
                            message.message_type, message.sequence, message.payload, message.fragmented
                        )
                    elif 1 <= message.message_type <= 66:  # Other Lidgren user-data families
                        payload = self.encryption.decrypt(message.payload) if self.encryption is not None else message.payload
                        self._messages.put_nowait((message.message_type, payload))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if self.connected:
                self._messages.put_nowait((-1, str(exc).encode("utf-8", errors="replace")))
                self.connected = False
                self.transport.close()
                if self._on_close is not None:
                    self._on_close()
                    self._on_close = None

    def _send_ack(self, message_type: int, sequence: int) -> None:
        payload = bytes((message_type,)) + struct.pack("<H", sequence)
        self.send_raw_datagram(_encode_library_frame(134, payload))

    def _accept_ordered(
        self, message_type: int, sequence: int, payload: bytes, fragmented: bool = False
    ) -> None:
        expected = self._recv_expected.get(message_type, 0)
        delta = (sequence - expected + 512) % 1024 - 512
        if delta < 0:
            return  # duplicate/late: already ACKed
        if delta > 63:
            return  # outside Lidgren's 64-message receive window
        if delta == 0:
            self._deliver_user_payload(message_type, payload, fragmented)
            expected = (expected + 1) % 1024
            held = self._recv_held.setdefault(message_type, {})
            while expected in held:
                held_payload, held_fragmented = held.pop(expected)
                self._deliver_user_payload(message_type, held_payload, held_fragmented)
                expected = (expected + 1) % 1024
            self._recv_expected[message_type] = expected
        else:
            self._recv_held.setdefault(message_type, {}).setdefault(sequence, (payload, fragmented))

    def _accept_unordered(
        self, message_type: int, sequence: int, payload: bytes, fragmented: bool = False
    ) -> None:
        """ReliableUnordered: ACK every copy, deduplicate within a 64-packet window."""
        expected = self._unordered_expected.get(message_type, 0)
        delta = (sequence - expected + 512) % 1024 - 512
        if delta < 0 or delta > 63:
            return
        seen = self._unordered_seen.setdefault(message_type, set())
        if sequence in seen:
            return
        seen.add(sequence)
        self._deliver_user_payload(message_type, payload, fragmented)
        while expected in seen:
            seen.remove(expected)
            expected = (expected + 1) % 1024
        self._unordered_expected[message_type] = expected

    def _deliver_user_payload(self, message_type: int, payload: bytes, fragmented: bool) -> None:
        if not fragmented:
            self._queue_decrypted_payload(message_type, payload)
            return
        group, total_bits, chunk_size, chunk_number, offset = _decode_fragment_header(payload)
        total_bytes = (total_bits + 7) // 8
        total_chunks = (total_bytes + chunk_size - 1) // chunk_size
        if total_bytes <= 0 or total_bytes > 32 * 1024 * 1024:
            raise WireError("fragmented Lidgren message exceeds the 32 MiB safety limit")
        if chunk_number >= total_chunks:
            raise WireError("Lidgren fragment index is outside the declared message")
        chunk = payload[offset:]
        expected_chunk_len = min(chunk_size, total_bytes - chunk_number * chunk_size)
        if len(chunk) != expected_chunk_len:
            raise WireError("Lidgren fragment has an invalid payload length")
        key = (message_type, group)
        state = self._fragment_groups.get(key)
        if state is None:
            state = {"bits": total_bits, "chunk_size": chunk_size, "chunks": {}}
            self._fragment_groups[key] = state
        elif state["bits"] != total_bits or state["chunk_size"] != chunk_size:
            raise WireError("inconsistent Lidgren fragment group metadata")
        chunks: dict[int, bytes] = state["chunks"]
        old = chunks.get(chunk_number)
        if old is not None and old != chunk:
            raise WireError("conflicting duplicate Lidgren fragment")
        chunks[chunk_number] = chunk
        if len(chunks) == total_chunks:
            assembled = b"".join(chunks[i] for i in range(total_chunks))
            del self._fragment_groups[key]
            # Encryption was applied to the original message before fragmentation.
            self._queue_decrypted_payload(message_type, assembled[:total_bytes])

    def _queue_decrypted_payload(self, message_type: int, payload: bytes) -> None:
        if self.encryption is not None:
            payload = self.encryption.decrypt(payload)
        self._messages.put_nowait((message_type, payload))

    async def receive_datagram(self, timeout: float | None = None) -> tuple[bytes, Any]:
        """Receive a raw UDP datagram before starting the demultiplexing reader."""
        if not self.connected:
            raise LidgrenError("Lidgren session is closed")
        if self._reader_task is not None:
            raise LidgrenError("raw receive_datagram cannot be used after the protocol reader starts; use receive_message")
        try:
            if timeout is None:
                return await self.incoming.get()
            return await asyncio.wait_for(self.incoming.get(), timeout)
        except asyncio.TimeoutError as exc:
            raise LidgrenError("Timed out waiting for UDP datagram") from exc

    def send_raw_datagram(self, data: bytes) -> None:
        if not self.connected:
            raise LidgrenError("Lidgren session is closed")
        self.transport.sendto(data, self.remote_addr)

    def close(self) -> None:
        if self.connected:
            self.connected = False
            if self._reader_task is not None:
                self._reader_task.cancel()
                self._reader_task = None
            self.transport.close()
            if self._on_close is not None:
                self._on_close()

    def disconnect(self, reason: str = "Client closing") -> None:
        """Send the Lidgren Disconnect library message and close the socket."""
        if self.connected:
            raw = reason.encode("utf-8")
            from ss14_wire import BitWriter, encode_lidgren_message
            writer = BitWriter()
            writer.write_varuint32(len(raw))
            writer.write_bytes(raw)
            self.send_raw_datagram(encode_lidgren_message(135, writer.finish()))
            self.close()


class LidgrenUDPClient:
    """Perform Lidgren Connect approval using the RobustToolbox app id.

    Returned sessions expose serial reliable-ordered and reliable-unordered
    senders, matching the two delivery families needed by initial RobustToolbox
    login and serializer/transfer setup.
    """
    def __init__(
        self,
        *,
        app_identifier: str = "RobustToolbox",
        retry_interval: float = 3.0,
        max_attempts: int = 5,
        timeout: float | None = None,
    ) -> None:
        if not app_identifier:
            raise ValueError("app_identifier is required")
        if retry_interval <= 0 or max_attempts < 1:
            raise ValueError("retry_interval and max_attempts must be positive")
        self.app_identifier = app_identifier
        self.retry_interval = retry_interval
        self.max_attempts = max_attempts
        self.timeout = timeout
        self._transport: asyncio.DatagramTransport | None = None
        self._incoming: asyncio.Queue[tuple[bytes, Any]] = asyncio.Queue(maxsize=1024)
        self._remote_addr: Any = None
        self._session: LidgrenSession | None = None

    async def connect(self, host: str, port: int = 1212) -> LidgrenSession:
        if self._transport is not None:
            raise LidgrenError("client is already connected or connecting")
        if not 1 <= port <= 65535:
            raise ValueError("port must be 1..65535")

        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        if not infos:
            raise LidgrenError(f"DNS lookup returned no addresses for {host}")
        family, _, _, _, remote_addr = infos[0]
        self._remote_addr = remote_addr

        self._incoming = asyncio.Queue(maxsize=1024)
        protocol = _DatagramProtocol(self._incoming)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0),
            family=family,
        )
        self._transport = transport  # type: ignore[assignment]

        unique_id = secrets.randbits(64)
        started = time.monotonic()
        packet = encode_lidgren_connect(self.app_identifier, unique_id, time.monotonic())
        try:
            for attempt in range(1, self.max_attempts + 1):
                transport.sendto(packet, remote_addr)
                wait_for = self.retry_interval
                if self.timeout is not None:
                    remaining = self.timeout - (time.monotonic() - started)
                    if remaining <= 0:
                        raise LidgrenError("connection timeout expired")
                    wait_for = min(wait_for, remaining)
                try:
                    datagram, sender = await asyncio.wait_for(self._incoming.get(), wait_for)
                except asyncio.TimeoutError:
                    if attempt == self.max_attempts:
                        raise LidgrenError("no Lidgren ConnectResponse from server")
                    continue

                if sender[0] != remote_addr[0] or sender[1] != remote_addr[1]:
                    continue
                for message in decode_lidgren_datagram(datagram):
                    if message.message_type == 135:
                        raise LidgrenError(_decode_disconnect_reason(message.payload))
                    if message.message_type != 132:
                        continue
                    app_id, remote_id, _remote_time, hail = decode_lidgren_connect_response(message.payload)
                    if app_id != self.app_identifier:
                        raise LidgrenError(
                            f"Lidgren app identifier mismatch: server={app_id!r}, client={self.app_identifier!r}"
                        )
                    transport.sendto(encode_lidgren_connection_established(time.monotonic()), remote_addr)
                    session = LidgrenSession(
                        transport=transport,
                        incoming=self._incoming,
                        remote_addr=remote_addr,
                        app_identifier=self.app_identifier,
                        local_unique_id=unique_id,
                        remote_unique_id=remote_id,
                        hail=hail,
                        _on_close=self._clear_transport,
                    )
                    self._session = session
                    session.start_reader()
                    return session
            raise LidgrenError("Lidgren handshake did not complete")
        except Exception:
            transport.close()
            self._transport = None
            raise

    def _clear_transport(self) -> None:
        self._transport = None
        self._session = None

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
        elif self._transport is not None:
            self._transport.close()
            self._transport = None


def _decode_disconnect_reason(payload: bytes) -> str:
    # Lidgren writes a UTF-8 string as varuint32 byte length + bytes.
    if not payload:
        return "server disconnected during Lidgren handshake"
    length = 0
    shift = 0
    offset = 0
    for _ in range(5):
        if offset >= len(payload):
            break
        b = payload[offset]
        offset += 1
        length |= (b & 0x7F) << shift
        if not b & 0x80:
            return payload[offset:offset + length].decode("utf-8", errors="replace")
        shift += 7
    return "server rejected Lidgren handshake"


def _encode_data_frame(
    message_type: int,
    sequence: int,
    payload: bytes,
    *,
    payload_bits: int | None = None,
) -> bytes:
    from ss14_wire import encode_lidgren_message
    return encode_lidgren_message(
        message_type, payload, sequence=sequence, payload_bits=payload_bits
    )

def _encode_library_frame(message_type: int, payload: bytes) -> bytes:
    from ss14_wire import encode_lidgren_message
    return encode_lidgren_message(message_type, payload)


def _decode_fragment_header(payload: bytes) -> tuple[int, int, int, int, int]:
    """Decode Lidgren's four unsigned Base128 fragment-header fields."""
    values: list[int] = []
    offset = 0
    for _ in range(4):
        value = 0
        shift = 0
        for _byte in range(5):
            if offset >= len(payload):
                raise WireError("truncated Lidgren fragment header")
            current = payload[offset]
            offset += 1
            value |= (current & 0x7F) << shift
            if not current & 0x80:
                break
            shift += 7
        else:
            raise WireError("Lidgren fragment header integer is too long")
        values.append(value)
    group, total_bits, chunk_size, chunk_number = values
    if group <= 0 or total_bits <= 0 or chunk_size <= 0:
        raise WireError("invalid Lidgren fragment metadata")
    return group, total_bits, chunk_size, chunk_number, offset
