#!/usr/bin/env python3
"""Opt-in F1 MsgState diagnostic probe.

Use only with an account and server that permit automated clients. Raw captures
may contain player/session/game data; they are written only when --capture-dir
is explicitly supplied. Never publish auth session files.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ss14_client import SS14ClientError, SS14HeadlessClient
from ss14_login import AuthCredentials


def summarize(state, world, applied, manifest_hash: str) -> dict:
    component_changes = sum(len(entity.component_changes) for entity in state.entity_states)
    return {
        "from_sequence": state.from_sequence,
        "to_sequence": state.to_sequence,
        "full_state": state.is_full_state,
        "entity_states": len(state.entity_states),
        "component_changes": component_changes,
        "entity_deletions": len(state.entity_deletions),
        "player_states": len(state.player_states),
        "world_entities": len(world),
        "local_player_entity": (
            world.local_player.id if world.local_player is not None else None
        ),
        "local_player_spawned": world.local_player_spawned,
        "apply": {
            "created_entities": len(applied.created_entities),
            "updated_entities": len(applied.updated_entities),
            "deleted_entities": len(applied.deleted_entities),
            "added_components": len(applied.added_components),
            "updated_components": len(applied.updated_components),
            "removed_components": len(applied.removed_components),
        },
        "client_manifest_serializer_sha256": manifest_hash,
    }


async def run(args: argparse.Namespace) -> int:
    credentials = AuthCredentials.from_file(args.session)
    client = SS14HeadlessClient(
        credentials,
        cache_dir=args.cache_dir,
        netserializer_manifest=args.manifest,
        allow_hwid=args.allow_hwid,
    )
    states: asyncio.Queue[dict] = asyncio.Queue()
    capture_dir = Path(args.capture_dir).expanduser() if args.capture_dir else None
    if capture_dir is not None:
        capture_dir.mkdir(parents=True, exist_ok=True)

    packet_index = 0

    def on_packet(body: bytes, **_):
        nonlocal packet_index
        packet_index += 1
        digest = hashlib.sha256(body).hexdigest()
        record = {"packet_index": packet_index, "bytes": len(body), "sha256": digest}
        if capture_dir is not None:
            path = capture_dir / f"msgstate-{packet_index:04d}.bin"
            path.write_bytes(body)
            record["saved_to"] = str(path)
        print(json.dumps({"msg_state_packet": record}, ensure_ascii=False), flush=True)

    def on_message(message, **_):
        body = message.body
        print(json.dumps({
            "message": {
                "name": message.name,
                "lidgren_type": message.message_type,
                "string_table_id": message.message_id,
                "body_bytes": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest(),
            }
        }, ensure_ascii=False), flush=True)

    def on_state(state, world, apply_result, **_):
        manifest_hash = (
            client.state_decoder.manifest.serializer_sha256
            if client.state_decoder is not None else "unavailable"
        )
        states.put_nowait(summarize(state, world, apply_result, manifest_hash))

    client.on("msg_state_packet", on_packet)
    client.on("game_state", on_state)
    client.on("message", on_message)
    client.on("disconnect", lambda reason, **_: print(
        json.dumps({"disconnect": reason}, ensure_ascii=False), flush=True
    ))

    try:
        try:
            await client.connect(
                args.host,
                args.port,
                username=args.username,
                server_info_url=args.server_info_url,
            )
        except SS14ClientError as exc:
            detail = str(exc)
            try:
                payload = json.loads(detail)
                if isinstance(payload, dict) and isinstance(payload.get("reason"), str):
                    detail = payload["reason"]
            except json.JSONDecodeError:
                pass

            if "hwid" in detail.lower():
                provider_failed = "cannot provide the requested hwid" in detail.lower()
                consent_missing = "server requires hwid identifiers" in detail.lower()
                if provider_failed:
                    error_code = "hwid_provider_error"
                    action = (
                        "No HWID was sent. Check that you are on Windows and that "
                        "the current user can read/write the RobustToolbox registry key."
                    )
                elif consent_missing:
                    error_code = "hwid_consent_required"
                    action = (
                        "Rerun with --allow-hwid to explicitly share the same "
                        "persistent RobustToolbox-compatible identifiers as the "
                        "official Windows client. No hardware serial numbers are read."
                    )
                else:
                    error_code = "hwid_rejected_by_server_or_auth"
                    action = (
                        "The server or Auth service rejected the supplied HWID. "
                        "Do not spoof identifiers or change server policy; check "
                        "whether this account and diagnostic client are permitted."
                    )
                print(json.dumps({
                    "connect_error": error_code,
                    "detail": detail,
                    "action": action,
                }, ensure_ascii=False), flush=True)
                return 3
            raise
        print(json.dumps({
            "connected": True,
            "host": args.host,
            "port": args.port,
            "mapped_string_count": len(client.bootstrap_result.mapped_strings),
            "mapping_from_cache": client.bootstrap_result.from_cache,
            "manifest_serializer_sha256": (
                client.state_decoder.manifest.serializer_sha256
                if client.state_decoder is not None else None
            ),
            "raw_capture_enabled": capture_dir is not None,
            "hwid_shared": bool(
                client.login_result and client.login_result.server_requested_hwid
            ),
        }, ensure_ascii=False), flush=True)

        for _ in range(args.states):
            try:
                result = await asyncio.wait_for(states.get(), timeout=args.timeout)
            except asyncio.TimeoutError:
                print(json.dumps({"timeout_waiting_for_game_state": True}), flush=True)
                return 2
            print(json.dumps({"game_state": result}, ensure_ascii=False), flush=True)
        return 0
    finally:
        await client.close("F1 diagnostic probe finished")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Server hostname")
    parser.add_argument("--port", type=int, default=1212)
    parser.add_argument("--username", required=True, help="SS14 account username")
    parser.add_argument("--allow-hwid", action="store_true", help="explicitly share persistent RobustToolbox-compatible HWID identifiers when requested by the server")
    parser.add_argument("--session", help="Auth session JSON; defaults to the CLI session")
    parser.add_argument("--server-info-url", help="Optional server HTTP base URL used for auth public-key lookup")
    parser.add_argument("--manifest", default=str(ROOT / "data/fobos/netserializer-map.json"))
    parser.add_argument("--cache-dir", default=".cache/ss14-strings")
    parser.add_argument("--states", type=int, default=3, help="Number of MsgState packets to decode")
    parser.add_argument("--timeout", type=float, default=60.0, help="Seconds to wait for each GameState")
    parser.add_argument("--capture-dir", help="OPTIONAL: save decrypted MsgState bodies (sensitive data)")
    args = parser.parse_args()
    if args.states < 1 or args.states > 100:
        parser.error("--states must be between 1 and 100")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
