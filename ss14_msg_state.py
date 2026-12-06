"""Decoder for the MsgState length/compression envelope (not GameState itself)."""
from __future__ import annotations
from dataclasses import dataclass
from ss14_robust import RobustProtocolError, _zstd_decompress
from ss14_wire import BitReader, WireError

DEFAULT_MAX_STATE_BYTES = 128 * 1024 * 1024

@dataclass(frozen=True, slots=True)
class MsgStatePayload:
    data: bytes
    uncompressed_size: int
    compressed_size: int
    @property
    def compressed(self):
        return self.compressed_size > 0

def decode_msg_state(body: bytes, *, max_state_bytes: int = DEFAULT_MAX_STATE_BYTES) -> MsgStatePayload:
    if max_state_bytes <= 0:
        raise ValueError("max_state_bytes must be positive")
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError("MsgState body must be bytes-like")
    reader = BitReader(bytes(body))
    raw_size, compressed_size = reader.read_varint32(), reader.read_varint32()
    if not 0 < raw_size <= max_state_bytes:
        raise RobustProtocolError(f"MsgState uncompressed size out of range: {raw_size}")
    if not 0 <= compressed_size <= max_state_bytes:
        raise RobustProtocolError(f"MsgState compressed size out of range: {compressed_size}")
    if compressed_size:
        payload = _zstd_decompress(reader.read_bytes(compressed_size), max_output=max_state_bytes)
        if len(payload) != raw_size:
            raise RobustProtocolError(f"MsgState decompressed size mismatch: expected {raw_size}, got {len(payload)}")
    else:
        payload = reader.read_bytes(raw_size)
    if reader.remaining_bytes():
        raise WireError("MsgState contains trailing bytes")
    return MsgStatePayload(payload, raw_size, compressed_size)
