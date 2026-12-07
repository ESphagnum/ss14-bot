import asyncio
import struct

import pytest

from ss14_lidgren import LidgrenError, LidgrenSession, LidgrenUDPClient
from ss14_wire import BitWriter, decode_lidgren_datagram, encode_lidgren_message


class FakeServer(asyncio.DatagramProtocol):
    def __init__(self, *, app_id="RobustToolbox"):
        self.app_id = app_id
        self.transport = None
        self.established = asyncio.get_running_loop().create_future()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        for frame in decode_lidgren_datagram(data):
            if frame.message_type == 131:
                writer = BitWriter()
                writer.write_string(self.app_id)
                writer.write_bytes(struct.pack("<qf", 42, 0.5))
                self.transport.sendto(encode_lidgren_message(132, writer.finish()), addr)
            elif frame.message_type == 133 and not self.established.done():
                self.established.set_result(True)


@pytest.mark.asyncio
async def test_lidgren_connect_approval_handshake_against_local_peer():
    loop = asyncio.get_running_loop()
    server = FakeServer()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    client = LidgrenUDPClient(timeout=2, retry_interval=0.2)
    try:
        session = await client.connect("127.0.0.1", port)
        assert session.connected
        assert session.remote_unique_id == 42
        assert session.app_identifier == "RobustToolbox"
        await asyncio.wait_for(server.established, 1)
        session.close()
    finally:
        client.close()
        transport.close()


@pytest.mark.asyncio
async def test_lidgren_rejects_app_identifier_mismatch():
    loop = asyncio.get_running_loop()
    server = FakeServer(app_id="OtherGame")
    transport, _ = await loop.create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    client = LidgrenUDPClient(timeout=1, retry_interval=0.2)
    try:
        with pytest.raises(LidgrenError, match="identifier mismatch"):
            await client.connect("127.0.0.1", port)
    finally:
        client.close()
        transport.close()


class ReliableServer(FakeServer):
    def __init__(self):
        super().__init__()
        self.reliable_received = asyncio.get_running_loop().create_future()
        self.client_addr = None

    def datagram_received(self, data, addr):
        self.client_addr = addr
        for frame in decode_lidgren_datagram(data):
            if frame.message_type == 131:
                writer = BitWriter()
                writer.write_string(self.app_id)
                writer.write_bytes(struct.pack("<qf", 43, 0.5))
                self.transport.sendto(encode_lidgren_message(132, writer.finish()), addr)
            elif frame.message_type == 133 and not self.established.done():
                self.established.set_result(True)
            elif frame.message_type == 67:
                ack = bytes((67,)) + struct.pack("<H", frame.sequence)
                self.transport.sendto(encode_lidgren_message(134, ack), addr)
                if not self.reliable_received.done():
                    self.reliable_received.set_result(frame.payload)


@pytest.mark.asyncio
async def test_reliable_ordered_send_ack_and_receive_reordering():
    loop = asyncio.get_running_loop()
    server = ReliableServer()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    client = LidgrenUDPClient(timeout=2, retry_interval=0.2)
    try:
        session = await client.connect("127.0.0.1", port)
        seq = await session.send_reliable_ordered(b"login-start")
        assert seq == 0
        assert await asyncio.wait_for(server.reliable_received, 1) == b"login-start"

        # Receiver must withhold sequence 1 until sequence 0 arrives.
        server.transport.sendto(encode_lidgren_message(67, b"second", sequence=1), server.client_addr)
        server.transport.sendto(encode_lidgren_message(67, b"first", sequence=0), server.client_addr)
        assert await session.receive_message(timeout=1) == (67, b"first")
        assert await session.receive_message(timeout=1) == (67, b"second")
        session.close()
    finally:
        client.close()
        transport.close()


class ReliableUnorderedServer(FakeServer):
    def __init__(self):
        super().__init__()
        self.received = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        for frame in decode_lidgren_datagram(data):
            if frame.message_type == 131:
                writer = BitWriter()
                writer.write_string(self.app_id)
                writer.write_bytes(struct.pack("<qf", 44, 0.5))
                self.transport.sendto(encode_lidgren_message(132, writer.finish()), addr)
            elif frame.message_type == 133 and not self.established.done():
                self.established.set_result(True)
            elif frame.message_type == 34:
                ack = bytes((34,)) + struct.pack("<H", frame.sequence)
                self.transport.sendto(encode_lidgren_message(134, ack), addr)
                if not self.received.done():
                    self.received.set_result((frame.sequence, frame.payload))


@pytest.mark.asyncio
async def test_reliable_unordered_send_waits_for_matching_ack():
    loop = asyncio.get_running_loop()
    server = ReliableUnorderedServer()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    client = LidgrenUDPClient(timeout=2, retry_interval=0.2)
    try:
        session = await client.connect("127.0.0.1", port)
        seq = await session.send_reliable_unordered(b"player-list-request")
        assert seq == 0
        assert await asyncio.wait_for(server.received, 1) == (0, b"player-list-request")
        session.close()
    finally:
        client.close()
        transport.close()

def test_send_unreliable_uses_lidgren_unreliable_user_frame():
    class CaptureTransport:
        def __init__(self):
            self.sent = []

        def sendto(self, data, address):
            self.sent.append((bytes(data), address))

        def close(self):
            pass

    transport = CaptureTransport()
    remote = ("127.0.0.1", 1212)
    session = LidgrenSession(
        transport=transport,
        incoming=asyncio.Queue(),
        remote_addr=remote,
        app_identifier="RobustToolbox",
        local_unique_id=1,
        remote_unique_id=2,
    )
    payload = bytes((3, 42, 0, 0, 0))

    async def send():
        assert await session.send_unreliable(payload) == 0
        assert await session.send_unreliable(payload) == 1

    asyncio.run(send())
    assert len(transport.sent) == 2
    first_packet, first_address = transport.sent[0]
    second_packet, second_address = transport.sent[1]
    assert first_address == second_address == remote
    [first] = decode_lidgren_datagram(first_packet)
    [second] = decode_lidgren_datagram(second_packet)
    assert first.message_type == second.message_type == 1  # NetDeliveryMethod.Unreliable
    assert first.sequence == 0 and second.sequence == 1
    assert first.payload == second.payload == payload
    session.close()
