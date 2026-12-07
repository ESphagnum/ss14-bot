import asyncio
import base64
import struct
import uuid
from types import SimpleNamespace

import pytest

from ss14_crypto import NetEncryption
from ss14_lidgren import LidgrenUDPClient
from ss14_login import AuthCredentials, RobustLoginClient, RobustLoginError
from ss14_hwid import HWIDPair
from ss14_wire import BitWriter, decode_lidgren_datagram, encode_lidgren_message
from ss14_protocol import encode_varint32


def test_register_join_hash_sends_modern_hwid_as_base64(monkeypatch):
    import ss14_login

    credentials = AuthCredentials(
        "auth-token",
        "00112233-4455-6677-8899-aabbccddeeff",
        "https://auth.example",
    )
    digest = bytes(range(32))
    modern_hwid = b"\\x00" + bytes(reversed(range(32)))
    captured = {}

    def fake_http_json(method, url, *, payload=None, headers=None, timeout=15.0):
        captured.update(method=method, url=url, payload=payload, headers=headers, timeout=timeout)
        return 200, {}

    monkeypatch.setattr(ss14_login, "_http_json", fake_http_json)
    ss14_login._register_join_hash(credentials, digest, 7.5, modern_hwid)

    assert captured["method"] == "POST"
    assert captured["url"] == "https://auth.example/api/session/join"
    assert captured["payload"] == {
        "hash": base64.b64encode(digest).decode("ascii"),
        "hwid": base64.b64encode(modern_hwid).decode("ascii"),
    }
    assert captured["headers"]["Authorization"] == "SS14Auth auth-token"
    assert captured["timeout"] == 7.5


class AuthLoginServer(asyncio.DatagramProtocol):
    def __init__(self, shared_secret: bytes, public_key: bytes, user_id: uuid.UUID):
        self.shared_secret = shared_secret
        self.public_key = public_key
        self.user_id = user_id
        self.transport = None
        self.client_addr = None
        self.login_start = asyncio.get_running_loop().create_future()
        self.login_start_bits = asyncio.get_running_loop().create_future()
        self.encryption_response = asyncio.get_running_loop().create_future()
        self.post_login = asyncio.get_running_loop().create_future()
        self.server_encryption = NetEncryption(shared_secret, is_server=True)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.client_addr = addr
        for frame in decode_lidgren_datagram(data):
            if frame.message_type == 131:
                writer = BitWriter()
                writer.write_string("RobustToolbox")
                writer.write_bytes(struct.pack("<qf", 9876, 1.0))
                self.transport.sendto(encode_lidgren_message(132, writer.finish()), addr)
            elif frame.message_type == 67:
                # Reliable Ordered ACK (message type + uint16 sequence number).
                ack = bytes((67,)) + struct.pack("<H", frame.sequence)
                self.transport.sendto(encode_lidgren_message(134, ack), addr)
                if not self.login_start.done():
                    self.login_start.set_result(frame.payload)
                    self.login_start_bits.set_result(frame.payload_bits)
                    challenge = (
                        b"\x00"            # false login-result bit + Lidgren byte padding
                        + b"\x08"          # ZigZag Int32(4)
                        + b"T0K3"
                        + b"\x40"          # ZigZag Int32(32)
                        + self.public_key
                        + b"\x01"          # WantHwid = true
                    )
                    self.transport.sendto(encode_lidgren_message(67, challenge, sequence=0), addr)
                elif not self.encryption_response.done():
                    self.encryption_response.set_result(frame.payload)
                    writer = BitWriter()
                    writer.write_string("BotTest")
                    writer.write_bytes(self.user_id.bytes_le)
                    writer.write_string("")
                    writer.write_bytes(b"\x00")  # LoginType
                    writer.write_bytes(bytes(100))  # Reserved writer bytes in current upstream
                    encrypted = self.server_encryption.encrypt(writer.finish())
                    self.transport.sendto(encode_lidgren_message(67, encrypted, sequence=1), addr)
                elif not self.post_login.done():
                    self.post_login.set_result(self.server_encryption.decrypt(frame.payload))
                    ack = bytes((67,)) + struct.pack("<H", frame.sequence)
                    self.transport.sendto(encode_lidgren_message(134, ack), addr)


@pytest.mark.asyncio
async def test_authenticated_login_reaches_msg_login_success(monkeypatch):
    shared_secret = bytes(range(32))
    public_key = bytes(reversed(range(32)))
    user_id = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
    server = AuthLoginServer(shared_secret, public_key, user_id)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    client = LidgrenUDPClient(timeout=2, retry_interval=0.1)

    import ss14_login
    calls = []
    legacy_hwid = bytes(range(32))
    modern_hwid = b"\x00" + bytes(reversed(range(32)))
    monkeypatch.setattr(ss14_login.os, "urandom", lambda size: shared_secret)
    monkeypatch.setattr(
        ss14_login,
        "get_robust_hwid",
        lambda: HWIDPair(legacy=legacy_hwid, modern=modern_hwid),
    )
    monkeypatch.setattr(
        ss14_login,
        "_register_join_hash",
        lambda credentials, digest, timeout, modern_hwid=None: calls.append(
            (credentials, digest, modern_hwid)
        ),
    )

    try:
        session = await client.connect("127.0.0.1", port)
        credentials = AuthCredentials("auth-token", str(user_id), "https://auth.example")
        result = await RobustLoginClient(timeout=2, encrypt=True).login(
            session, credentials, "BotTest", allow_hwid=True
        )

        assert result.login.username == "BotTest"
        assert result.login.user_id == user_id
        assert result.login.patron_tier is None
        assert result.login.login_type == 0
        assert result.shared_secret == shared_secret
        assert result.server_requested_hwid is True
        assert calls and len(calls[0][1]) == 32
        assert calls[0][2] == modern_hwid
        assert await asyncio.wait_for(server.login_start, 1)
        assert await asyncio.wait_for(server.login_start_bits, 1) == (1 + len("BotTest")) * 8 + 3
        response_body = await asyncio.wait_for(server.encryption_response, 1)
        assert response_body[:16] == user_id.bytes_le
        assert response_body.endswith(encode_varint32(len(legacy_hwid)) + legacy_hwid)
        assert session.encryption is result.encryption
        next_seq = await session.send_reliable_ordered(b"post-login-action")
        assert next_seq == 2
        assert await asyncio.wait_for(server.post_login, 1) == b"post-login-action"
        session.close()
    finally:
        client.close()
        transport.close()


@pytest.mark.asyncio
async def test_authenticated_login_requires_explicit_hwid_consent():
    shared_secret = bytes(range(32))
    public_key = bytes(reversed(range(32)))
    user_id = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
    server = AuthLoginServer(shared_secret, public_key, user_id)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    client = LidgrenUDPClient(timeout=2, retry_interval=0.1)

    try:
        session = await client.connect("127.0.0.1", port)
        credentials = AuthCredentials("auth-token", str(user_id), "https://auth.example")
        with pytest.raises(RobustLoginError, match="Server requires HWID identifiers"):
            await RobustLoginClient(timeout=2, encrypt=True).login(
                session, credentials, "BotTest"
            )
        assert not server.encryption_response.done()
        session.close()
    finally:
        client.close()
        transport.close()

