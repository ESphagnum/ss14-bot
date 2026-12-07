"""Small, wire-compatible pieces of the RobustToolbox authentication handshake.

This module contains Auth challenge primitives used after MsgEncryptionRequest.
Lidgren UDP framing and transport bootstrap are implemented separately.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import uuid

from ss14_sodium import SodiumUnavailable, load_sodium


class ProtocolError(ValueError):
    """Invalid handshake input or an unavailable crypto backend."""


def decode_base64(value: str, label: str) -> bytes:
    """Decode standard Base64, accepting missing padding but no junk."""
    text = value.strip()
    if not text:
        raise ProtocolError(f"{label}: пустое значение")
    text += "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError(f"{label}: некорректный Base64") from exc


def make_auth_hash(shared_secret: bytes, server_public_key: bytes) -> bytes:
    """RobustToolbox MakeAuthHash(sharedSecret, serverPublicKey)."""
    if len(shared_secret) != 32:
        raise ProtocolError(f"shared secret должен быть 32 байта, получено {len(shared_secret)}")
    if len(server_public_key) != 32:
        raise ProtocolError(f"публичный ключ сервера должен быть 32 байта, получено {len(server_public_key)}")
    return hashlib.sha256(shared_secret + server_public_key).digest()


def seal_auth_material(shared_secret: bytes, verify_token: bytes, server_public_key: bytes) -> bytes:
    """Seal [shared secret || verify token] to the server's Curve25519 key.

    Requires PyNaCl or system libsodium. This is crypto_box_seal, matching the
    CryptoBox.Seal call used by RobustToolbox.
    """
    if len(shared_secret) != 32:
        raise ProtocolError("shared secret должен быть длиной 32 байта")
    if len(verify_token) != 4:
        raise ProtocolError(f"verify token должен быть длиной 4 байта, получено {len(verify_token)}")
    if len(server_public_key) != 32:
        raise ProtocolError(f"публичный ключ сервера должен быть длиной 32 байта, получено {len(server_public_key)}")

    try:
        backend = load_sodium()
    except SodiumUnavailable as exc:
        raise ProtocolError(str(exc)) from exc
    return backend.box_seal(shared_secret + verify_token, server_public_key)



def parse_msg_encryption_request(data: bytes) -> tuple[bytes, bytes, bool]:
    """Parse the message body sent by RobustToolbox MsgEncryptionRequest.

    The server writes a leading false login-result boolean, pads to the next
    byte, then writes the message fields. Both forms (with or without that
    one-byte preamble) are accepted. Returns (verify_token, public_key,
    want_hwid). A zero-length public key means the server expects the client
    to use its previously cached key.
    """
    def read_varint(buf: bytes, offset: int) -> tuple[int, int]:
        # RobustToolbox calls Lidgren ReadVariableInt32, which is zig-zag
        # encoded (not unsigned Base128). Positive lengths are encoded as 2*n.
        raw = 0
        shift = 0
        for _ in range(5):
            if offset >= len(buf):
                raise ProtocolError("challenge обрезан внутри varint")
            byte = buf[offset]
            offset += 1
            raw |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                if raw > 0xFFFFFFFF:
                    raise ProtocolError("длина поля challenge выходит за UInt32")
                value = (raw >> 1) ^ -(raw & 1)
                if value < 0:
                    raise ProtocolError("отрицательная длина поля challenge")
                return value, offset
            shift += 7
        raise ProtocolError("слишком длинный varint в challenge")

    def parse_at(offset: int) -> tuple[bytes, bytes, bool]:
        token_length, offset = read_varint(data, offset)
        if token_length != 4:
            raise ProtocolError(f"ожидался 4-байтовый verify token, получено {token_length}")
        token_end = offset + token_length
        if token_end > len(data):
            raise ProtocolError("challenge обрезан внутри verify token")
        verify_token = data[offset:token_end]
        key_length, offset = read_varint(data, token_end)
        if key_length not in (0, 32):
            raise ProtocolError(f"server public key должен быть 0 или 32 байта, получено {key_length}")
        key_end = offset + key_length
        if key_end >= len(data):
            raise ProtocolError("challenge не содержит флаг WantHwid")
        public_key = data[offset:key_end]
        want_hwid = bool(data[key_end] & 0x01)
        return verify_token, public_key, want_hwid

    if not data:
        raise ProtocolError("пустой challenge")
    try:
        return parse_at(0)
    except ProtocolError as direct_error:
        prefixed_error: ProtocolError | None = None
        if data[0] == 0x00:
            try:
                return parse_at(1)
            except ProtocolError as exc:
                prefixed_error = exc

        # Do not print the challenge bytes: they contain a one-time verify
        # token and the server's public key. The first byte and total length
        # are enough to tell whether this looks like the expected envelope.
        context = f" (challenge_bytes={len(data)}, first_byte=0x{data[0]:02x})"
        if prefixed_error is not None:
            raise ProtocolError(
                f"{direct_error}; with zero-byte status preamble: "
                f"{prefixed_error}{context}"
            ) from direct_error
        raise ProtocolError(f"{direct_error}{context}") from direct_error

def encode_varint32(value: int) -> bytes:
    """Encode Lidgren WriteVariableInt32 (signed Base128 with zig-zag)."""
    if not -(1 << 31) <= value < (1 << 31):
        raise ProtocolError("значение вне диапазона Int32")
    raw = ((value << 1) ^ (value >> 31)) & 0xFFFFFFFF
    result = bytearray()
    while raw >= 0x80:
        result.append((raw & 0x7F) | 0x80)
        raw >>= 7
    result.append(raw)
    return bytes(result)


def build_msg_encryption_response(user_id: str | uuid.UUID, sealed_data: bytes, legacy_hwid: bytes = b"") -> bytes:
    """Serialize MsgEncryptionResponse's Robust/Lidgren message body.

    Layout from MsgEncryptionResponse.WriteToBuffer:
      Guid UserId; ZigZag-VarInt32 sealed length; sealed bytes;
      ZigZag-VarInt32 legacy-HWID length; legacy-HWID bytes.

    This is the message body, not a complete Lidgren UDP datagram.
    """
    try:
        parsed_user_id = user_id if isinstance(user_id, uuid.UUID) else uuid.UUID(str(user_id))
    except (ValueError, AttributeError) as exc:
        raise ProtocolError("user_id в локальной сессии не является корректным UUID") from exc
    if len(sealed_data) > 0x7FFFFFFF or len(legacy_hwid) > 0x7FFFFFFF:
        raise ProtocolError("слишком большое поле handshake")

    # .NET Guid.ToByteArray() layout, used by Lidgren's Guid writer.
    return b"".join((
        parsed_user_id.bytes_le,
        encode_varint32(len(sealed_data)),
        sealed_data,
        encode_varint32(len(legacy_hwid)),
        legacy_hwid,
    ))
