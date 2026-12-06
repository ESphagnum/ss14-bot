import struct
import pytest

from ss14_crypto import NetEncryption
from ss14_sodium import SodiumUnavailable, load_sodium

try:
    load_sodium()
except SodiumUnavailable:
    pytest.skip("PyNaCl/libsodium unavailable", allow_module_level=True)


def test_client_nonce_starts_at_three_and_round_trips():
    key = bytes(range(32))
    client = NetEncryption(key, is_server=False)
    server = NetEncryption(key, is_server=True)
    encrypted = client.encrypt(b"robust message")
    assert struct.unpack_from("<Q", encrypted)[0] == 3
    assert server.decrypt(encrypted) == b"robust message"


def test_server_nonce_starts_at_two():
    key = bytes([9]) * 32
    server = NetEncryption(key, is_server=True)
    client = NetEncryption(key, is_server=False)
    encrypted = server.encrypt(b"server message")
    assert struct.unpack_from("<Q", encrypted)[0] == 2
    assert client.decrypt(encrypted) == b"server message"


def test_tampered_ciphertext_rejected():
    cipher = NetEncryption(bytes(32))
    encrypted = bytearray(cipher.encrypt(b"secret"))
    encrypted[-1] ^= 0x80
    with pytest.raises(Exception):
        NetEncryption(bytes(32)).decrypt(bytes(encrypted))
