import pytest
from ss14_msg_state import decode_msg_state
from ss14_robust import RobustProtocolError
from ss14_wire import BitWriter, WireError

def varint(value):
    writer = BitWriter()
    writer.write_varint32(value)
    return writer.finish()

def test_raw_payload():
    payload = b"opaque game-state bytes"
    result = decode_msg_state(varint(len(payload)) + varint(0) + payload)
    assert result.data == payload and not result.compressed

def test_bad_lengths_and_trailing_data():
    with pytest.raises(RobustProtocolError):
        decode_msg_state(varint(-1) + varint(0))
    with pytest.raises(WireError):
        decode_msg_state(varint(1) + varint(0) + b"ab")
    with pytest.raises(ValueError):
        decode_msg_state(b"", max_state_bytes=0)
