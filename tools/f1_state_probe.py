#!/usr/bin/env python3
"""Opt-in F1 lifecycle and MsgState diagnostic probe.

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
import uuid
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ss14_client import PlayerEntry, SS14ClientError, SS14HeadlessClient
from ss14_login import AuthCredentials


# RobustToolbox SessionStatus at the engine revision pinned by this project.
SESSION_STATUS_NAMES = {
    0: "Zombie",
    1: "Connecting",
    2: "Connected",
    3: "InGame",
    4: "Disconnected",
}


def session_status_name(status: int) -> str:
    """Return the pinned RobustToolbox SessionStatus name."""
    return SESSION_STATUS_NAMES.get(status, f"Unknown({status})")


def find_local_session(players: Sequence[PlayerEntry], user_id: uuid.UUID) -> PlayerEntry | None:
    return next((player for player in players if player.user_id == user_id), None)


def summarize(state, world, applied, manifest_hash: str) -> dict[str, Any]:
    component_changes = sum(len(entity.component_changes) for entity in state.entity_states)
    local_session = (
        world.sessions.get(world.local_user_id)
        if world.local_user_id is not None
        else None
    )
    return {
        "from_sequence": state.from_sequence,
        "to_sequence": state.to_sequence,
        "full_state": state.is_full_state,
        "entity_states": len(state.entity_states),
        "component_changes": component_changes,
        "entity_deletions": len(state.entity_deletions),
        "player_states": len(state.player_states),
        "world_entities": len(world),
        "local_session": (
            {
                "name": local_session.name,
                "status": local_session.status,
                "status_name": session_status_name(local_session.status),
                "controlled_entity": (
                    local_session.controlled_entity.id
                    if local_session.controlled_entity is not None
                    else None
                ),
            }
            if local_session is not None
            else None
        ),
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


async def _next_state_or_disconnect(
    states: asyncio.Queue[dict[str, Any]],
    disconnected: asyncio.Event,
    timeout: float,
) -> tuple[str, dict[str, Any] | None]:
    state_task = asyncio.create_task(states.get())
    disconnect_task = asyncio.create_task(disconnected.wait())
    tasks = (state_task, disconnect_task)
    try:
        done, _ = await asyncio.wait(
            tasks,
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if state_task in done:
            return "state", state_task.result()
        if disconnect_task in done:
            return "disconnect", None
        return "timeout", None
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def _error_detail(error: Exception) -> str:
    detail = str(error)
    try:
        payload = json.loads(detail)
        if isinstance(payload, dict) and isinstance(payload.get("reason"), str):
            return payload["reason"]
    except json.JSONDecodeError:
        pass
    return detail


async def run(args: argparse.Namespace) -> int:
    credentials = AuthCredentials.from_file(args.session)
    client = SS14HeadlessClient(
        credentials,
        cache_dir=args.cache_dir,
        netserializer_manifest=args.manifest,
        allow_hwid=args.allow_hwid,
    )
    states: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    disconnected = asyncio.Event()
    disconnect_info: dict[str, str | None] = {"reason": None}
    counters = {
        "msg_state_packets": 0,
        "raw_msg_state_messages": 0,
        "decoded_states": 0,
    }
    capture_dir = Path(args.capture_dir).expanduser() if args.capture_dir else None
    if capture_dir is not None:
        capture_dir.mkdir(parents=True, exist_ok=True)

    loop = asyncio.get_running_loop()
    started = loop.time()
    current_stage = "starting"

    def report_stage(stage: str, **fields: Any) -> None:
        nonlocal current_stage
        current_stage = stage
        print(
            json.dumps(
                {
                    "lifecycle": {
                        "stage": stage,
                        "elapsed_ms": round((loop.time() - started) * 1000),
                        **fields,
                    }
                },
                ensure_ascii=False,
            ),
            flush=True,
        )

    packet_index = 0

    def on_packet(body: bytes, **_):
        nonlocal packet_index
        packet_index += 1
        counters["msg_state_packets"] += 1
        digest = hashlib.sha256(body).hexdigest()
        record = {"packet_index": packet_index, "bytes": len(body), "sha256": digest}
        if capture_dir is not None:
            path = capture_dir / f"msgstate-{packet_index:04d}.bin"
            path.write_bytes(body)
            record["saved_to"] = str(path)
        report_stage("msg_state_packet_received", **record)

    def on_message(message, **_):
        body = message.body
        if message.name == "MsgState":
            counters["raw_msg_state_messages"] += 1
        print(
            json.dumps(
                {
                    "message": {
                        "name": message.name,
                        "lidgren_type": message.message_type,
                        "string_table_id": message.message_id,
                        "body_bytes": len(body),
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                    }
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        if message.name == "MsgState" and client.state_decoder is None:
            report_stage(
                "msg_state_received_without_decoder",
                reason="state_decoder_unavailable",
                body_bytes=len(body),
            )

    def on_state(state, world, apply_result, **_):
        counters["decoded_states"] += 1
        manifest_hash = (
            client.state_decoder.manifest.serializer_sha256
            if client.state_decoder is not None
            else "unavailable"
        )
        result = summarize(state, world, apply_result, manifest_hash)
        states.put_nowait(result)
        report_stage(
            "msg_state_decoded_and_applied",
            to_sequence=state.to_sequence,
            world_entities=len(world),
            local_player_spawned=world.local_player_spawned,
        )

    def on_disconnect(reason, **_):
        disconnect_info["reason"] = str(reason)
        disconnected.set()
        report_stage("disconnected", reason=str(reason))

    def on_error(error, **details):
        # Log the exception without overwriting the last completed lifecycle stage.
        print(
            json.dumps(
                {
                    "client_error": {
                        "error_type": type(error).__name__,
                        "detail": str(error),
                        "phase": details.get("phase", current_stage),
                        "message_name": details.get("message_name"),
                        "message_type": details.get("message_type"),
                        "message_id": details.get("message_id"),
                        "message_body_bytes": details.get("message_body_bytes"),
                    }
                },
                ensure_ascii=False,
            ),
            flush=True,
        )

    client.on("connecting", lambda **data: report_stage("transport_connecting", **data))
    client.on(
        "transport_connected",
        lambda **data: report_stage("lidgren_transport_connected", **data),
    )
    client.on(
        "authenticated",
        lambda **data: report_stage(
            "authenticated_bootstrap_pending",
            username=data.get("username"),
            user_id=str(data.get("user_id")) if data.get("user_id") is not None else None,
        ),
    )
    client.on("connected", lambda **data: report_stage("robust_bootstrap_complete"))
    client.on("msg_state_packet", on_packet)
    client.on("game_state", on_state)
    client.on("message", on_message)
    client.on("disconnect", on_disconnect)
    client.on("error", on_error)

    try:
        report_stage("connecting")
        try:
            await client.connect(
                args.host,
                args.port,
                username=args.username,
                server_info_url=args.server_info_url,
            )
        except SS14ClientError as exc:
            detail = _error_detail(exc)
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
                report_stage(
                    "connect_failed",
                    reason=error_code,
                    phase=current_stage,
                    detail=detail,
                    action=action,
                )
                return 3
            report_stage(
                "connect_failed",
                reason="login_or_bootstrap_failed",
                phase=current_stage,
                detail=detail,
            )
            return 3
        except Exception as exc:
            report_stage(
                "connect_failed",
                reason="login_or_bootstrap_failed",
                phase=current_stage,
                error_type=type(exc).__name__,
                detail=str(exc),
            )
            return 3

        bootstrap = client.bootstrap_result
        transfer_mode = (
            "websocket_connected"
            if bootstrap is not None and bootstrap.transfer.http_endpoint is not None
            else "lidgren_ack_sent"
        )
        print(
            json.dumps(
                {
                    "connected": True,
                    "host": args.host,
                    "port": args.port,
                    "mapped_string_count": (
                        len(bootstrap.mapped_strings) if bootstrap is not None else None
                    ),
                    "mapping_from_cache": (
                        bootstrap.from_cache if bootstrap is not None else None
                    ),
                    "manifest_serializer_sha256": (
                        client.state_decoder.manifest.serializer_sha256
                        if client.state_decoder is not None
                        else None
                    ),
                    "transfer_transport": transfer_mode,
                    "resource_loading": "not_implemented",
                    "raw_capture_enabled": capture_dir is not None,
                    "hwid_shared": bool(
                        client.login_result and client.login_result.server_requested_hwid
                    ),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        report_stage(
            "waiting_for_msg_player_list",
            timeout_seconds=args.timeout,
            poll_interval_seconds=args.poll_interval,
        )

        local_user_id = uuid.UUID(str(credentials.user_id))
        player_list_deadline = loop.time() + args.timeout
        player_list_attempt = 0
        local_entry: PlayerEntry | None = None
        player_list_received = False

        while loop.time() < player_list_deadline:
            player_list_attempt += 1
            remaining = player_list_deadline - loop.time()
            try:
                player_list = await client.get_player_list(
                    timeout=min(args.poll_interval, remaining)
                )
            except Exception as exc:
                if disconnected.is_set() or not client.connected:
                    report_stage(
                        "player_list_interrupted",
                        reason="connection_closed_before_player_list",
                        detail=str(exc),
                        disconnect_reason=disconnect_info["reason"],
                    )
                    return 4
                if "timed out" in str(exc).lower():
                    report_stage(
                        "waiting_for_msg_player_list",
                        attempt=player_list_attempt,
                    )
                    continue
                report_stage(
                    "player_list_request_failed",
                    reason="player_list_request_or_decode_error",
                    detail=str(exc),
                )
                return 4

            player_list_received = True
            local_entry = find_local_session(player_list.players, local_user_id)
            if local_entry is None:
                report_stage(
                    "player_list_received_local_session_missing",
                    players=len(player_list.players),
                    attempt=player_list_attempt,
                )
            else:
                report_stage(
                    "player_list_received",
                    players=len(player_list.players),
                    local_session_status=local_entry.status,
                    local_session_status_name=session_status_name(local_entry.status),
                    attempt=player_list_attempt,
                )
                if local_entry.status == 3:
                    report_stage(
                        "session_ingame_confirmed",
                        evidence="MsgPlayerList",
                        local_session_status=local_entry.status,
                        local_session_status_name="InGame",
                    )
                    break

            remaining = player_list_deadline - loop.time()
            if remaining > 0:
                await asyncio.sleep(min(args.poll_interval, remaining))

        if not player_list_received:
            report_stage(
                "lifecycle_incomplete",
                reason="msg_player_list_timeout",
                timeout_seconds=args.timeout,
            )
            return 4
        if local_entry is None:
            report_stage(
                "lifecycle_incomplete",
                reason="local_session_not_found_in_player_list",
                timeout_seconds=args.timeout,
            )
            return 4
        if local_entry.status != 3:
            report_stage(
                "lifecycle_incomplete",
                reason="session_not_in_game",
                local_session_status=local_entry.status,
                local_session_status_name=session_status_name(local_entry.status),
                timeout_seconds=args.timeout,
            )
            return 4

        for index in range(args.states):
            outcome, result = await _next_state_or_disconnect(
                states,
                disconnected,
                args.timeout,
            )
            if outcome == "timeout":
                if counters["raw_msg_state_messages"] and client.state_decoder is None:
                    reason = "msg_state_decoder_unavailable"
                elif counters["msg_state_packets"] > counters["decoded_states"]:
                    reason = "msg_state_decode_apply_or_ack_failed"
                else:
                    reason = "ingame_but_no_msg_state"
                report_stage(
                    "msg_state_wait_timeout",
                    reason=reason,
                    state_index=index + 1,
                    timeout_seconds=args.timeout,
                    msg_state_packets=counters["msg_state_packets"],
                    raw_msg_state_messages=counters["raw_msg_state_messages"],
                    decoded_states=counters["decoded_states"],
                    disconnect_reason=disconnect_info["reason"],
                )
                return 2

            if outcome == "disconnect":
                if counters["raw_msg_state_messages"] and client.state_decoder is None:
                    reason = "msg_state_decoder_unavailable"
                elif counters["msg_state_packets"] > counters["decoded_states"]:
                    reason = "msg_state_decode_apply_or_ack_failed"
                else:
                    reason = "disconnected_before_msg_state"
                report_stage(
                    "msg_state_wait_interrupted",
                    reason=reason,
                    state_index=index + 1,
                    msg_state_packets=counters["msg_state_packets"],
                    decoded_states=counters["decoded_states"],
                    disconnect_reason=disconnect_info["reason"],
                )
                return 2

            assert result is not None
            print(
                json.dumps(
                    {"game_state": {"index": index + 1, **result}},
                    ensure_ascii=False,
                ),
                flush=True,
            )

        return 0
    finally:
        await client.close("F1 lifecycle probe finished")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Server hostname")
    parser.add_argument("--port", type=int, default=1212)
    parser.add_argument("--username", required=True, help="SS14 account username")
    parser.add_argument(
        "--allow-hwid",
        action="store_true",
        help="explicitly share persistent RobustToolbox-compatible HWID identifiers when requested by the server",
    )
    parser.add_argument("--session", help="Auth session JSON; defaults to the CLI session")
    parser.add_argument(
        "--server-info-url",
        help="Optional server HTTP base URL used for auth public-key lookup",
    )
    parser.add_argument(
        "--manifest",
        default=str(ROOT / "data/fobos/netserializer-map.json"),
    )
    parser.add_argument("--cache-dir", default=".cache/ss14-strings")
    parser.add_argument("--states", type=int, default=3, help="Number of MsgState packets to decode")
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Seconds to wait for MsgPlayerList/InGame and for each decoded GameState",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between MsgPlayerList requests while waiting for InGame",
    )
    parser.add_argument(
        "--capture-dir",
        help="OPTIONAL: save decrypted MsgState bodies (sensitive data)",
    )
    args = parser.parse_args()
    if args.states < 1 or args.states > 100:
        parser.error("--states must be between 1 and 100")
    if args.timeout <= 0 or args.poll_interval <= 0:
        parser.error("--timeout and --poll-interval must be positive")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
