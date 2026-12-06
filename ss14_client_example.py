"""Example: connect a headless client and subscribe to server events."""
from __future__ import annotations

import argparse
import asyncio
import logging

from ss14_client import SS14HeadlessClient
from ss14_login import AuthCredentials


async def run(args: argparse.Namespace) -> None:
    client = SS14HeadlessClient(
        AuthCredentials.from_file(args.session_file),
        cache_dir=args.string_cache,
    )

    client.on("connecting", lambda **event: print(f"Connecting to {event['host']}:{event['port']}"))
    client.on("authenticated", lambda **event: print(f"Authenticated as {event['username']}"))
    client.on("connected", lambda **event: print(
        f"RobustToolbox bootstrap complete; mapped strings={event['mapped_string_count']}"
    ))
    client.on("player_list", lambda **event: print(
        "Players:", ", ".join(player.name for player in event["players"])
    ))
    client.on("message", lambda **event: logging.debug("Net message: %s", event["message"].name))
    client.on("disconnect", lambda **event: print("Disconnected:", event["reason"]))
    client.on("error", lambda **event: logging.error("Client error: %s", event["error"]))

    try:
        await client.connect(
            args.host,
            args.port,
            username=args.username,
            server_info_url=args.server_info_url,
        )
        players = await client.get_player_list(timeout=args.timeout)
        print(f"Player list received: {len(players.players)} player(s)")

        if args.command:
            await client.send_console_command(args.command)

        print("Headless client running. Press Ctrl+C to exit.")
        while client.connected:
            await asyncio.sleep(0.25)
    finally:
        await client.close("Example finished")


def main() -> None:
    parser = argparse.ArgumentParser(description="SS14 headless client API example")
    parser.add_argument("host", help="SS14 server hostname or IP")
    parser.add_argument("--port", type=int, default=1212)
    parser.add_argument("--username", required=True, help="SS14 account username")
    parser.add_argument("--server-info-url", help="Optional server HTTP base URL for /info")
    parser.add_argument("--session-file", help="Path to ss14-cli Auth session JSON")
    parser.add_argument("--string-cache", default=".cache/ss14-strings")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--command", help="Optional server console command (permissions apply)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        print("Stopped")


if __name__ == "__main__":
    main()
