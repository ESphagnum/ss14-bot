import base64
import hashlib
import uuid

import pytest

from ss14_protocol import (
    ProtocolError,
    build_msg_encryption_response,
    decode_base64,
    encode_varint32,
    make_auth_hash,
)


def test_make_auth_hash_matches_robust_formula():
    shared = bytes(range(32))
    public = bytes(range(32, 64))
    assert make_auth_hash(shared, public) == hashlib.sha256(shared + public).digest()


def test_make_auth_hash_requires_exact_key_lengths():
    with pytest.raises(ProtocolError):
        make_auth_hash(b"short", bytes(32))
    with pytest.raises(ProtocolError):
        make_auth_hash(bytes(32), b"short")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, b"\x00"),
        (127, b"\xfe\x01"),
        (128, b"\x80\x02"),
        (300, b"\xd8\x04"),
        (16384, b"\x80\x80\x02"),
    ],
)
def test_encode_varint32(value, expected):
    assert encode_varint32(value) == expected


def test_encode_varint32_supports_signed_zigzag_values():
    assert encode_varint32(-1) == b"\x01"
    with pytest.raises(ProtocolError):
        encode_varint32(-(1 << 31) - 1)


def test_msg_encryption_response_layout():
    user_id = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
    sealed = b"sealed-payload"
    result = build_msg_encryption_response(user_id, sealed)
    expected = user_id.bytes_le + encode_varint32(len(sealed)) + sealed + encode_varint32(0)
    assert result == expected


def test_decode_base64_accepts_missing_padding():
    assert decode_base64(base64.b64encode(b"abcd").decode().rstrip("="), "field") == b"abcd"


def test_decode_base64_rejects_garbage():
    with pytest.raises(ProtocolError):
        decode_base64("not base64!!", "field")


def test_sealed_auth_material_uses_sodium_seal():
    from ss14_protocol import seal_auth_material
    from ss14_sodium import SodiumUnavailable, load_sodium

    try:
        load_sodium()
    except SodiumUnavailable:
        pytest.skip("PyNaCl/libsodium unavailable")
    result = seal_auth_material(bytes(32), b"1234", bytes(range(32)))
    assert len(result) == 48 + 36  # crypto_box_SEALBYTES + shared secret + verify token


def test_auth_hash_base64_round_trip():
    digest = make_auth_hash(bytes([1]) * 32, bytes([2]) * 32)
    encoded = base64.b64encode(digest).decode("ascii")
    assert decode_base64(encoded, "hash") == digest


def test_parse_msg_encryption_request_with_status_preamble():
    from ss14_protocol import parse_msg_encryption_request

    verify = b"ABCD"
    public = bytes(range(32))
    payload = b"\x00" + b"\x08" + verify + b"\x40" + public + b"\x01"
    assert parse_msg_encryption_request(payload) == (verify, public, True)


def test_parse_msg_encryption_request_without_preamble():
    from ss14_protocol import parse_msg_encryption_request

    verify = b"WXYZ"
    payload = b"\x08" + verify + b"\x00" + b"\x00"
    assert parse_msg_encryption_request(payload) == (verify, b"", False)


def test_parse_msg_encryption_request_rejects_bad_token_length_with_safe_diagnostics():
    from ss14_protocol import parse_msg_encryption_request

    # 0x36 is a ZigZag-encoded length of 27. The exception must not expose
    # challenge bytes because they include a one-time verify token and key.
    with pytest.raises(ProtocolError, match=r"получено 27.*challenge_bytes=6, first_byte=0x36"):
        parse_msg_encryption_request(bytes([0x36]) + b"abc" + bytes([0x00, 0x00]))
