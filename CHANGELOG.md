# Changelog

## 0.6.0

- Added `ss14_robust.py`: server string table, mapped-string serializer handshake, Zstandard decompression, BLAKE2b-256 verification, and hash-addressed mapping cache.
- Added transfer initialization for both Lidgren ACK mode and HTTP/WebSocket mode (`RT-Key`, `RT-UserId`). Raw incoming transfer frames are exposed, but chunked transfer envelope parsing is not yet implemented.
- Added `ReliableUnordered` send/receive support for Lidgren type 34, including serial ACK/retry sender, deduplication, and inbound fragment reassembly before NetEncryption decryption.
- Added `ss14_client.py`: high-level `SS14HeadlessClient`, background event pump, `get_player_list()`, `MsgPlayerList` decoder/request, generic registered net-message sender, and `MsgConCmd` helper.
- Added `ss14_client_example.py` to demonstrate event subscriptions and a headless connection.
- Added packaging extras for WebSocket transfer and Python Zstandard.
- Added local tests for the WebSocket transfer handshake and high-level client API.
- No live public-server integration test has been performed; this version still does not decode entity/component state or control a spawned character.

## 0.5.0

- Added `RobustLoginClient` for authenticated login through `MsgLoginSuccess` over an approved Lidgren session.
- Added `ReliableOrdered` send/receive for message types 67..98, ACK handling, ordered buffering, and retransmission.
- Added session-level NetEncryption activation, including plaintext `MsgEncryptionResponse` and encrypted post-response user messages.
- Added a system `libsodium` ctypes fallback when PyNaCl is not installed.
- Added tests for local UDP handshake, reliable message reordering, Auth challenge/login exchange, and encrypted traffic.
- Improved bot lifecycle so transport authentication and local-player spawn are separate steps.

The client has not been tested against a live public SS14 server. It still does not complete the string-table/resource/entity bootstrap or control a spawned character.
