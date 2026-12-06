"""Mineflayer-style event-driven usage example.

MockTransport is only for local API demos/tests. It does not connect to SS14.
"""
import asyncio
import logging

from ss14_bot import BotOptions, ChatLogger, MockTransport, SS14Bot


async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    bot = SS14Bot(BotOptions(host="localhost", port=1212), MockTransport())
    await bot.use(ChatLogger())
    bot.on("connecting", lambda e: print("Connecting..."))
    bot.on("spawn", lambda e: print("Spawned (mock transport)"))
    bot.on("chat", lambda e: print(e.data))

    await bot.start()  # returns immediately; runner lives in the background
    try:
        await bot.wait_for("spawn", timeout=2)
        print("Bot API is ready")
        await bot.chat("Hello from a mock SS14 bot")
    finally:
        await bot.stop()


if __name__ == "__main__":
    asyncio.run(main())
