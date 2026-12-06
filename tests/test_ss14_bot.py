import asyncio
import pytest
from ss14_bot import BotOptions, BotState, MockTransport, SS14Bot

@pytest.mark.asyncio
async def test_chat_and_command_validation():
    transport = MockTransport()
    bot = SS14Bot(BotOptions("localhost"), transport)
    bot.state = BotState.ONLINE
    await bot.chat("hello")
    await bot.command("/help")
    assert transport.sent_chat == ["hello"]
    assert transport.sent_commands == ["/help"]
    with pytest.raises(ValueError):
        await bot.command("help")

@pytest.mark.asyncio
async def test_events_and_plugins():
    transport = MockTransport()
    bot = SS14Bot(BotOptions("localhost"), transport)
    seen = []
    bot.on("chat", lambda e: seen.append(e.data["message"]))
    await bot.emit("chat", message="hi")
    assert seen == ["hi"]

@pytest.mark.asyncio
async def test_duplicate_plugin_rejected():
    from ss14_bot import BotPlugin
    class P(BotPlugin): name = "p"
    bot = SS14Bot(BotOptions("localhost"), MockTransport())
    await bot.use(P())
    with pytest.raises(ValueError):
        await bot.use(P())

@pytest.mark.asyncio
async def test_start_is_non_blocking_and_wait_for_spawn():
    transport = MockTransport()
    bot = SS14Bot(BotOptions("localhost", reconnect=False), transport)
    await bot.start()
    event = await bot.wait_until_online(timeout=1)
    assert event.name == "spawn"
    assert bot.state is BotState.ONLINE
    await bot.stop()

@pytest.mark.asyncio
async def test_wait_for_predicate_and_once():
    bot = SS14Bot(BotOptions("localhost"), MockTransport())
    seen = []
    bot.once("chat", lambda event: seen.append(event.data["message"]))
    waiter = asyncio.create_task(bot.wait_for(
        "chat", timeout=1, predicate=lambda event: event.data.get("message") == "target"
    ))
    await asyncio.sleep(0)  # let wait_for register its listener
    await bot.emit("chat", message="ignored")
    await bot.emit("chat", message="target")
    event = await waiter
    await bot.emit("chat", message="third")
    assert event.data["message"] == "target"
    assert seen == ["ignored"]


@pytest.mark.asyncio
async def test_wait_until_online_returns_immediately_when_already_spawned():
    bot = SS14Bot(BotOptions("localhost"), MockTransport())
    bot.state = BotState.ONLINE
    event = await bot.wait_until_online(timeout=0.01)
    assert event.name == "spawn"


@pytest.mark.asyncio
async def test_end_event_emitted_once_after_terminal_connection_error():
    class FailingTransport(MockTransport):
        async def connect(self, options):
            raise ConnectionError("test failure")

    bot = SS14Bot(BotOptions("localhost", reconnect=False), FailingTransport())
    endings = []
    bot.on("end", lambda event: endings.append(event.name))
    await bot.start()
    await bot.wait_closed()
    await bot.stop()
    assert endings == ["end"]
