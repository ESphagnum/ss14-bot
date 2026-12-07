import asyncio
import struct
import uuid

import pytest

from ss14_client import (
    PlayerEntry,
    PlayerList,
    SS14HeadlessClient,
    decode_player_list,
    encode_console_command,
)
from ss14_login import AuthCredentials
from ss14_entities import EntityState, GameState
from ss14_robust import RobustStringTable
from ss14_wire import BitWriter, WireError


def make_player_list(entries):
    body = bytearray(struct.pack("<i", len(entries)))
    for user_id, name, status in entries:
        body.extend(user_id.bytes_le)
        writer = BitWriter()
        writer.write_string(name)
        body.extend(writer.finish())
        body.append(status)
    return bytes(body)


def test_decode_player_list():
    alice = uuid.UUID("12345678-1234-5678-90ab-cdef12345678")
    body = make_player_list([(alice, "Alice", 2)])
    assert decode_player_list(body) == PlayerList((PlayerEntry(alice, "Alice", 2),))


def test_decode_player_list_rejects_bad_count_and_trailing_data():
    with pytest.raises(WireError):
        decode_player_list(struct.pack("<i", -1))
    with pytest.raises(WireError):
        decode_player_list(struct.pack("<i", 0) + b"x")


def test_encode_console_command_matches_lidgren_string():
    assert encode_console_command("/say hello") == b"\x09say hello"
    with pytest.raises(ValueError):
        encode_console_command(" / ")


class FakeSession:
    def __init__(self):
        self.unordered = []
        self.ordered = []
        self.unreliable = []

    async def send_reliable_unordered(self, payload):
        self.unordered.append(bytes(payload))
        return len(self.unordered) - 1

    async def send_reliable_ordered(self, payload):
        self.ordered.append(bytes(payload))
        return len(self.ordered) - 1

    async def send_unreliable(self, payload):
        self.unreliable.append(bytes(payload))
        return 0


class FakeBootstrap:
    def __init__(self):
        self.string_table = RobustStringTable()
        self.string_table.update([
            (1, "MsgPlayerListReq"),
            (2, "MsgConCmd"),
            (3, "MsgStateAck"),
        ])


@pytest.mark.asyncio
async def test_headless_client_sends_player_list_and_console_command():
    bot = SS14HeadlessClient(AuthCredentials(token="token", user_id="00000000-0000-0000-0000-000000000001"))
    session = FakeSession()
    bot.session = session
    bot.bootstrap = FakeBootstrap()
    bot.connected = True

    await bot.request_player_list()
    await bot.send_console_command("/status")

    assert session.unordered[0] == b"\x01"  # MsgPlayerListReq, empty body
    assert session.unordered[1] == b"\x02\x06status"  # MsgConCmd + Lidgren string
    await bot.send_net_message("MsgStateAck", struct.pack("<I", 9), delivery="unreliable")
    assert session.unreliable == [b"\x03" + struct.pack("<I", 9)]


class FakeReceivingBootstrap(FakeBootstrap):
    def __init__(self):
        super().__init__()
        import asyncio
        self.messages = asyncio.Queue()

    async def receive_net_message(self, session, timeout=None):
        if timeout is None:
            return await self.messages.get()
        return await asyncio.wait_for(self.messages.get(), timeout)

    async def close(self):
        return None


@pytest.mark.asyncio
async def test_headless_client_event_pump_emits_player_list_without_manual_polling():
    from ss14_robust import NetMessage

    bot = SS14HeadlessClient(AuthCredentials(token="token", user_id="u"))
    bot.session = object()
    bot.bootstrap = FakeReceivingBootstrap()
    bot.connected = True

    import asyncio
    received_event = asyncio.get_running_loop().create_future()
    bot.on("player_list", lambda **data: received_event.set_result(data["players"]))

    player_id = uuid.UUID("12345678-1234-5678-90ab-cdef12345678")
    body = make_player_list([(player_id, "Eve", 1)])
    await bot.bootstrap.messages.put(NetMessage(34, 3, "MsgPlayerList", body))
    bot._receive_task = asyncio.create_task(bot._receive_loop())

    players_from_event = await asyncio.wait_for(received_event, 1)
    players_from_queue = await bot.receive(timeout=1)
    assert players_from_event == (PlayerEntry(player_id, "Eve", 1),)
    assert players_from_queue == PlayerList((PlayerEntry(player_id, "Eve", 1),))

    bot._receive_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await bot._receive_task
    bot._receive_task = None
    bot.connected = False


@pytest.mark.asyncio
async def test_get_player_list_requests_and_returns_decoded_response():
    bot = SS14HeadlessClient(AuthCredentials(token="token", user_id="u"))
    session = FakeSession()
    bot.session = session
    bot.bootstrap = FakeBootstrap()
    bot.connected = True

    player_id = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    expected = PlayerList((PlayerEntry(player_id, "BotUser", 0),))
    await bot._receive_queue.put(expected)

    result = await bot.get_player_list(timeout=1)
    assert result == expected
    assert session.unordered == [b"\x01"]

@pytest.mark.asyncio
async def test_game_state_event_pump_sends_unreliable_state_ack():
    from ss14_robust import NetMessage

    class Decoder:
        def decode_msg_state(self, _body):
            return GameState(0, 42, entity_states=(EntityState(7),))

    bot = SS14HeadlessClient(AuthCredentials(token="token", user_id="u"))
    session = FakeSession()
    bootstrap = FakeReceivingBootstrap()
    bot.session = session
    bot.bootstrap = bootstrap
    bot.state_decoder = Decoder()
    bot.connected = True

    loop = asyncio.get_running_loop()
    received = loop.create_future()
    bot.on("game_state", lambda **data: received.set_result(data["state"]))

    await bootstrap.messages.put(NetMessage(1, 0, "MsgState", b"fixture"))
    bot._receive_task = asyncio.create_task(bot._receive_loop())
    try:
        state = await asyncio.wait_for(received, 1)
        assert state.to_sequence == 42
        assert session.unreliable == [b"\x03" + struct.pack("<I", 42)]
        assert bot.entity_world.sequence == 42
    finally:
        bot.connected = False
        bot._receive_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await bot._receive_task
        bot._receive_task = None




@pytest.mark.asyncio
async def test_receive_loop_emits_error_context_when_message_decode_fails():
    from ss14_robust import NetMessage

    class BrokenDecoder:
        def decode_msg_state(self, _body):
            raise ValueError("Invalid Boolean value 234")

    bot = SS14HeadlessClient(AuthCredentials(token="token", user_id="u"))
    bot.session = FakeSession()
    bootstrap = FakeReceivingBootstrap()
    bot.bootstrap = bootstrap
    bot.state_decoder = BrokenDecoder()
    bot.connected = True

    loop = asyncio.get_running_loop()
    error_future = loop.create_future()

    def on_error(**data):
        if not error_future.done():
            error_future.set_result(data)

    bot.on("error", on_error)
    await bootstrap.messages.put(NetMessage(1, 7, "MsgState", b"fixture"))
    bot._receive_task = asyncio.create_task(bot._receive_loop())

    try:
        error = await asyncio.wait_for(error_future, 1)
        await asyncio.wait_for(bot._receive_task, 1)
        assert error["phase"] == "receive_loop"
        assert error["message_name"] == "MsgState"
        assert error["message_type"] == 1
        assert error["message_id"] == 7
        assert error["message_body_bytes"] == len(b"fixture")
        assert "Invalid Boolean value 234" in str(error["error"])
        assert bot.connected is False
    finally:
        bot._receive_task = None
