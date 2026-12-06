"""RobustToolbox/Lidgren primitive message serializers.

Only formats confirmed against the upstream RobustToolbox implementation are
implemented here. This module does not claim to implement full netmessage IDs,
reliability channels, or entity serialization.
"""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass


class WireError(ValueError):
    """Malformed or unsupported Robust/Lidgren message data."""


class BitWriter:
    def __init__(self) -> None:
        self._data = bytearray()
        self._bits = 0

    def write_bit(self, value: bool) -> None:
        byte_index, bit_index = divmod(self._bits, 8)
        if byte_index == len(self._data):
            self._data.append(0)
        if value:
            self._data[byte_index] |= 1 << bit_index
        self._bits += 1

    def write_bytes(self, value: bytes) -> None:
        if self._bits % 8:
            raise WireError("byte field is not aligned")
        self._data.extend(value)
        self._bits += len(value) * 8

    def write_varuint32(self, value: int) -> None:
        if not 0 <= value <= 0xFFFFFFFF:
            raise WireError("varuint32 out of range")
        while value >= 0x80:
            self.write_bytes(bytes(((value & 0x7F) | 0x80,)))
            value >>= 7
        self.write_bytes(bytes((value,)))

    def write_varint32(self, value: int) -> None:
        if not -(1 << 31) <= value < (1 << 31):
            raise WireError("varint32 out of range")
        zigzag = ((value << 1) ^ (value >> 31)) & 0xFFFFFFFF
        self.write_varuint32(zigzag)

    def write_string(self, value: str | None) -> None:
        raw = (value or "").encode("utf-8")
        self.write_varuint32(len(raw))
        self.write_bytes(raw)

    @property
    def bit_length(self) -> int:
        """Number of meaningful bits written (before final-byte padding)."""
        return self._bits

    def finish(self) -> bytes:
        return bytes(self._data)


class BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = memoryview(data)
        self.bit_position = 0

    def _need(self, bits: int) -> None:
        if bits < 0 or self.bit_position + bits > len(self.data) * 8:
            raise WireError("message truncated")

    def read_bit(self) -> bool:
        self._need(1)
        byte_index, bit_index = divmod(self.bit_position, 8)
        result = bool((self.data[byte_index] >> bit_index) & 1)
        self.bit_position += 1
        return result

    def align_byte(self) -> None:
        self.bit_position = (self.bit_position + 7) & ~7

    def read_bytes(self, length: int) -> bytes:
        if length < 0:
            raise WireError("negative field length")
        self.align_byte()
        self._need(length * 8)
        start = self.bit_position // 8
        self.bit_position += length * 8
        return self.data[start:start + length].tobytes()

    def read_varuint32(self) -> int:
        result = 0
        shift = 0
        for _ in range(5):
            byte = self.read_bytes(1)[0]
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                if result > 0xFFFFFFFF:
                    raise WireError("varuint32 overflow")
                return result
            shift += 7
        raise WireError("varuint32 too long")

    def read_varint32(self) -> int:
        raw = self.read_varuint32()
        return (raw >> 1) ^ -(raw & 1)

    def read_string(self, *, max_bytes: int = 1_048_576) -> str:
        length = self.read_varuint32()
        if length > max_bytes:
            raise WireError("string exceeds configured limit")
        try:
            return self.read_bytes(length).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WireError("invalid UTF-8 string") from exc

    def remaining_bytes(self) -> bytes:
        self.align_byte()
        start = self.bit_position // 8
        return self.data[start:].tobytes()


def encode_msg_login_start_payload(
    username: str,
    *,
    can_auth: bool,
    need_pub_key: bool,
    encrypt: bool = True,
) -> tuple[bytes, int]:
    """Serialize MsgLoginStart and return (padded bytes, exact payload bits)."""
    if not username or len(username.encode("utf-8")) > 256:
        raise WireError("username must contain 1..256 UTF-8 bytes")
    writer = BitWriter()
    writer.write_string(username)
    writer.write_bit(can_auth)
    writer.write_bit(need_pub_key)
    writer.write_bit(encrypt)
    return writer.finish(), writer.bit_length


def encode_msg_login_start(
    username: str,
    *,
    can_auth: bool,
    need_pub_key: bool,
    encrypt: bool = True,
) -> bytes:
    """Serialize the special pre-auth MsgLoginStart message."""
    return encode_msg_login_start_payload(
        username, can_auth=can_auth, need_pub_key=need_pub_key, encrypt=encrypt
    )[0]


@dataclass(frozen=True, slots=True)
class LoginSuccess:
    username: str
    user_id: uuid.UUID
    patron_tier: str | None
    login_type: int


def decode_msg_login_success(data: bytes) -> LoginSuccess:
    """Decode the MsgLoginSuccess body as currently serialized upstream."""
    reader = BitReader(data)
    username = reader.read_string(max_bytes=256)
    user_id = uuid.UUID(bytes_le=reader.read_bytes(16))
    tier = reader.read_string(max_bytes=1024)
    login_type = reader.read_bytes(1)[0]
    return LoginSuccess(username, user_id, tier or None, login_type)


def encode_guid(value: uuid.UUID) -> bytes:
    """Serialize a .NET Guid as Lidgren's 16-byte little-endian layout."""
    return value.bytes_le


def decode_guid(data: bytes) -> uuid.UUID:
    if len(data) != 16:
        raise WireError("Guid must be exactly 16 bytes")
    return uuid.UUID(bytes_le=data)


def encode_lidgren_message(
    message_type: int,
    payload: bytes,
    *,
    sequence: int = 0,
    fragmented: bool = False,
    payload_bits: int | None = None,
) -> bytes:
    """Encode a single Lidgren message header + body as a UDP datagram."""
    if not 0 <= message_type <= 255:
        raise WireError("message type must fit in one byte")
    if not 0 <= sequence <= 0x7FFF:
        raise WireError("Lidgren sequence must be 15-bit")
    bits = len(payload) * 8 if payload_bits is None else payload_bits
    if not 0 <= bits <= 0xFFFF or (bits + 7) // 8 != len(payload):
        raise WireError("payload bit length does not match payload size")
    low = ((sequence << 1) | int(fragmented)) & 0xFF
    high = sequence >> 7
    return bytes((message_type, low, high)) + struct.pack("<H", bits) + payload


@dataclass(frozen=True, slots=True)
class LidgrenMessage:
    message_type: int
    sequence: int
    fragmented: bool
    payload_bits: int
    payload: bytes


def decode_lidgren_datagram(datagram: bytes) -> list[LidgrenMessage]:
    """Decode concatenated Lidgren message frames; fragments remain opaque."""
    messages: list[LidgrenMessage] = []
    offset = 0
    while offset < len(datagram):
        if len(datagram) - offset < 5:
            raise WireError("truncated Lidgren message header")
        message_type = datagram[offset]
        low, high = datagram[offset + 1], datagram[offset + 2]
        fragmented = bool(low & 1)
        sequence = (low >> 1) | (high << 7)
        payload_bits = struct.unpack_from("<H", datagram, offset + 3)[0]
        payload_size = (payload_bits + 7) // 8
        start = offset + 5
        end = start + payload_size
        if end > len(datagram):
            raise WireError("truncated Lidgren message payload")
        messages.append(LidgrenMessage(
            message_type, sequence, fragmented, payload_bits, datagram[start:end]
        ))
        offset = end
    return messages


def encode_lidgren_connect(app_identifier: str, unique_id: int, local_time: float) -> bytes:
    """Build the library-level Lidgren Connect packet (message type 131)."""
    if not app_identifier:
        raise WireError("Lidgren app identifier is required")
    writer = BitWriter()
    writer.write_string(app_identifier)
    writer.write_bytes(struct.pack("<qf", _to_signed_int64(unique_id), local_time))
    return encode_lidgren_message(131, writer.finish())


def decode_lidgren_connect_response(payload: bytes) -> tuple[str, int, float, bytes]:
    """Decode ConnectResponse body: app id, peer id, peer time, optional hail."""
    reader = BitReader(payload)
    app_id = reader.read_string(max_bytes=256)
    remote_id, remote_time = struct.unpack("<qf", reader.read_bytes(12))
    return app_id, remote_id, remote_time, reader.remaining_bytes()


def encode_lidgren_connection_established(local_time: float) -> bytes:
    return encode_lidgren_message(133, struct.pack("<f", local_time))


def _to_signed_int64(value: int) -> int:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise WireError("peer identifier must be an unsigned 64-bit value")
    return value if value < (1 << 63) else value - (1 << 64)
