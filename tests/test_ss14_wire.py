import struct
import uuid

import pytest

from ss14_wire import (
    BitWriter,
    WireError,
    decode_lidgren_connect_response,
    decode_lidgren_datagram,
    decode_msg_login_success,
    encode_lidgren_connect,
    encode_lidgren_connection_established,
    encode_lidgren_message,
    encode_msg_login_start,
    encode_msg_login_start_payload,
)


def test_login_start_serializes_string_and_three_lsb_first_bits():
    body = encode_msg_login_start("Bot", can_auth=True, need_pub_key=False, encrypt=True)
    # UTF-8 byte length, bytes, then bool bits: 1 + 0*2 = 0b00000101.
    assert body == b"\x03Bot\x05"


def test_login_start_preserves_exact_unpadded_bit_length_in_lidgren_frame():
    body, bit_length = encode_msg_login_start_payload(
        "Bot", can_auth=True, need_pub_key=False, encrypt=True
    )
    assert bit_length == len(body) * 8 - 5
    [frame] = decode_lidgren_datagram(
        encode_lidgren_message(67, body, payload_bits=bit_length)
    )
    assert frame.payload_bits == bit_length
    assert frame.payload == body


def test_login_start_validates_username():
    with pytest.raises(WireError):
        encode_msg_login_start("", can_auth=False, need_pub_key=True)
    with pytest.raises(WireError):
        encode_msg_login_start("é" * 129, can_auth=False, need_pub_key=True)


def test_lidgren_header_round_trip():
    payload = b"hello"
    datagram = encode_lidgren_message(67, payload, sequence=0x1234)
    [message] = decode_lidgren_datagram(datagram)
    assert message.message_type == 67
    assert message.sequence == 0x1234
    assert message.fragmented is False
    assert message.payload_bits == 40
    assert message.payload == payload


def test_lidgren_can_decode_multiple_frames_in_one_datagram():
    packet = encode_lidgren_message(131, b"a") + encode_lidgren_message(132, b"bc")
    messages = decode_lidgren_datagram(packet)
    assert [m.message_type for m in messages] == [131, 132]
    assert [m.payload for m in messages] == [b"a", b"bc"]


def test_lidgren_rejects_truncated_headers_and_payloads():
    with pytest.raises(WireError):
        decode_lidgren_datagram(b"\x83\x00")
    with pytest.raises(WireError):
        decode_lidgren_datagram(b"\x83\x00\x00\x10\x00x")


def test_connect_packet_fields():
    packet = encode_lidgren_connect("RobustToolbox", 0x0102030405060708, 1.5)
    [frame] = decode_lidgren_datagram(packet)
    assert frame.message_type == 131
    # string len=13; then int64 and float32 little endian
    assert frame.payload[:14] == b"\x0dRobustToolbox"
    assert frame.payload[14:22] == bytes.fromhex("0807060504030201")
    assert struct.unpack("<f", frame.payload[22:26])[0] == 1.5


def test_connect_response_decoder():
    writer = BitWriter()
    writer.write_string("RobustToolbox")
    writer.write_bytes(struct.pack("<qf", 987654, 3.25))
    writer.write_bytes(b"hail")
    assert decode_lidgren_connect_response(writer.finish()) == (
        "RobustToolbox", 987654, 3.25, b"hail"
    )


def test_connection_established_message_type_and_payload():
    [frame] = decode_lidgren_datagram(encode_lidgren_connection_established(2.5))
    assert frame.message_type == 133
    assert struct.unpack("<f", frame.payload)[0] == 2.5


def test_login_success_decoder_dotnet_guid_layout():
    user_id = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
    writer = BitWriter()
    writer.write_string("TestBot")
    writer.write_bytes(user_id.bytes_le)
    writer.write_string("Gold")
    writer.write_bytes(b"\x02")
    decoded = decode_msg_login_success(writer.finish())
    assert decoded.username == "TestBot"
    assert decoded.user_id == user_id
    assert decoded.patron_tier == "Gold"
    assert decoded.login_type == 2
