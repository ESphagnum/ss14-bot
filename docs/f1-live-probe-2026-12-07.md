# Local server live probe — 2026-12-07

## Test setup

The probe was run against an authorized local SS14 server with one requested state and a 30-second timeout:

```bash
python tools/f1_state_probe.py --host localhost --port 1212 --username <LOCAL_USERNAME> --allow-hwid --states 1 --timeout 30
```

HWID sharing was explicitly opted into for this test. No HWID values, Auth tokens, or raw packet bodies are included in this report.

## Observed result

- Lidgren UDP transport connected and the server approved the peer.
- Auth/login and Robust mapped-string bootstrap completed.
- The client loaded 409,062 mapped strings from its local cache.
- Transfer initialization was acknowledged over Lidgren. Resource/prototype loading remains `not_implemented`.
- The server returned a player list containing one player; the local session was reported as `Connected` (status 2), not `InGame` (status 3).
- The receive path observed server entity messages, then terminated with `Invalid Boolean value 234` (`0xEA`).
- The client did not report a successfully decoded/applied `MsgState`, and no player `spawn` was established.

The server-side log records the peer as approved and connected. The disconnect reason shown by the server was the probe's own `F1 lifecycle probe finished` close reason, so it should not be read as an independent server rejection.

## What this proves

This run is live integration evidence for transport approval, Auth/login, mapped-string bootstrap, transfer-init acknowledgement, and a `MsgPlayerList` response against the local server.

It is **not** evidence of successful `MsgState` decoding, entity-world application, player spawn, public-server compatibility, or complete resource loading.

## Diagnostic limitation

The run used `raw_capture_enabled=false`. Therefore it did not retain a decrypted `MsgState` body or a packet fixture, and it cannot support a byte-for-byte regression fixture. The new decoder diagnostics report the invalid byte offset and serializer field path; receive-loop errors also include the message metadata when that message has already been identified. For a further authorized reproduction, an opt-in `--capture-dir` may be used locally; keep the resulting files private because they can contain player and game-state data.


## Follow-up decoder finding

A subsequent probe captured the first decrypted `MsgState` body locally
(42,946 bytes; SHA-256
`de682f45cc842ac847fa0bc0f5de655b424b404f0cf28f151001e31387c21977`).
The diagnostic localized the earlier value `0xEA` to
`EntityStates[26].DeployableTurretExemptAccessLevelChangedMessage.Enabled`.

Inspection of the exact NetSerializer `v1.1.1` source shows that bool decoding
is `byte != 0`; `0xEA` is therefore a valid `true`, not a malformed value.
The Python decoder's strict `value in (0, 1)` check was incorrect and is
replaced with the upstream non-zero semantics. A parametrized regression test
now covers `0, 1, 2, 234, 255`.

The same run exposed a separate `NameError` in the probe's `on_error`
callback: it read `details` but the callback accepted `**_`. The callback
now accepts `**details`, so message metadata can be printed.

Only the payload hash and size were logged; no raw payload file was retained
or uploaded. Future captures should remain local and private because decrypted
game-state data may contain player and world information.
