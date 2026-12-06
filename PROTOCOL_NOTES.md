# RobustToolbox / Lidgren protocol notes (v0.6.0)

These notes document the implemented protocol slices and remaining work for a
Mineflayer-style headless SS14 bot. The exact target server revision must be
checked: RobustToolbox and its Lidgren fork evolve.

## Lidgren UDP layer

`ss14_lidgren.py` implements:

1. Initial `Connect` (131), `ConnectResponse` (132), and
   `ConnectionEstablished` (133) handshake using the `RobustToolbox` app ID.
2. ReliableOrdered types 67..98: one in-flight message per channel, ACK wait,
   retries, and in-order receive buffering.
3. ReliableUnordered type 34: one in-flight message, ACK/retry and receive
   deduplication while delivering out of order.
4. Lidgren `Acknowledge` type 134, Ping/Pong keepalive, and inbound fragment
   reassembly for reliable ordered/unordered messages.
5. NetEncryption is applied to the complete Robust message before Lidgren
   fragmentation, so incoming fragments are reassembled before decryption.

The five-byte Lidgren frame header is: 8-bit type; fragment flag + 15-bit
sequence; little-endian 16-bit payload bit length; payload. ACK bodies are
3-byte tuples: 8-bit original message type + little-endian uint16 sequence.
Fragment headers use four unsigned Base128 integers: group ID, total bits,
chunk byte size, chunk number.

This is not a full Lidgren port. The sender currently serializes rather than
using the upstream 64-slot selective-repeat window. Outbound fragmentation,
reliable-sequenced types 35..66, ACK batching, MTU discovery, full RTT handling,
congestion semantics and complete lifecycle behavior remain unfinished.

## RobustToolbox login

`ss14_login.RobustLoginClient` performs the authenticated login challenge and
parses `MsgLoginSuccess`:

1. Send `MsgLoginStart` on ReliableOrdered type 67.
2. Parse `MsgEncryptionRequest` (verify token, public key, HWID flag).
3. Generate 32-byte shared secret; compute `SHA256(sharedSecret || publicKey)`;
   seal `sharedSecret || verifyToken` with `crypto_box_seal`.
4. POST `/api/session/join` with `Authorization: SS14Auth <token>`.
5. Send plaintext `MsgEncryptionResponse`; subsequent Robust messages use
   XChaCha20-Poly1305-IETF NetEncryption.
6. Receive and decode `MsgLoginSuccess`.

The Auth hash is `SHA256(sharedSecret || serverPublicKey)`. The client does not
generate or send HWID. `MsgLoginSuccess` is not equivalent to a spawned player.

## Post-login string table and mapped-string handshake

RobustToolbox `NetManager.HandleInitialHandshakeComplete` sends the full
network message string table, then waits for both serializer handshake and
transfer initialization before emitting its network `Connected` event.

`ss14_robust.py` implements the first serializer exchange:

- The first packet is `MsgStringTableEntries`, fixed Robust net-message ID 0.
  The body is uint32 count then pairs of signed ZigZag variable ID + Lidgren
  string. The byte prefix on every Robust net packet is the message ID.
- `MsgMapStrServerHandshake` (`MsgGroups.String`, ReliableOrdered 67) carries
  signed-ZigZag length + mapped-string hash.
- `MsgMapStrClientHandshake` (`MsgGroups.String`, ReliableOrdered 67) carries
  a one-bit `NeedsStrings` flag.
- `MsgMapStrStrings` (`MsgGroups.Core`, ReliableUnordered 34) carries signed
  ZigZag package length + a Zstandard-compressed package.
- Package content decompresses to NetSerializer primitive-encoded uint32
  string count, then uint32 UTF-8 byte lengths and strings. The digest is
  BLAKE2b with a 32-byte digest over this uncompressed stream.
- The client validates the digest, caches the compressed package by hash, and
  sends `NeedsStrings=false` after either loading a cache or receiving a valid
  package.

The cache is verified on every read. A missing Zstandard implementation is
reported distinctly rather than deleting the cache as if it were corrupt.

## Transfer initialization

The server next sends `MsgTransferInit` on ReliableOrdered type 67.

- If HTTP transfer is disabled, `HttpInfo` is null. The client sends an empty
  `MsgTransferAckInit` (ReliableOrdered type 67), which completes the Lidgren
  transfer handshake.
- If HTTP transfer is enabled, `HttpInfo` contains a WebSocket endpoint and a
  32-byte key. The client opens that endpoint with headers `RT-Key` (Base64 key)
  and `RT-UserId` (authenticated Guid). In this path the client does **not** send
  `MsgTransferAckInit`; server initialization completes when the WebSocket is
  accepted.

The current client keeps this WebSocket open and exposes raw incoming binary
frames. It does not yet parse Robust's chunked transfer envelope, perform
transfer backpressure, write remote resource streams, or download prototypes.

## Available Python-facing API

`ss14_client.SS14HeadlessClient` combines Lidgren, Auth login and the above
RobustToolbox bootstrap. Its `connected` event means the network serializer and
transfer-init phases are complete, not that the player entity is spawned. It
supports:

- `request_player_list()` / `MsgPlayerList` decoder;
- `send_console_command()` / `MsgConCmd` (server permissions still apply);
- `send_net_message(name, body, delivery=...)` for message IDs announced in the
  server string table, using ReliableOrdered or ReliableUnordered;
- generic `message` events for payloads which are not decoded by the client.

`MsgChatMessage` and `MsgState` require content-specific NetSerializer type
registries, which are not yet implemented. The client cannot currently decode
entity/component states, identify the local player, move, use items, interact,
or send in-game chat messages.

## Upstream references

Checked against current public upstream source files:

- `Robust.Shared/Network/NetManager.ClientConnect.cs`
- `Robust.Shared/Network/NetManager.cs`
- `Robust.Shared/Network/NetEncryption.cs`
- `Robust.Shared/Network/StringTable.cs`
- `Robust.Shared/Serialization/RobustMappedStringSerializer.cs`
- `Robust.Shared/Serialization/RobustMappedStringSerializer.MappedStringDict.cs`
- `Robust.Shared/Network/Messages/MsgMapStrClientHandshake.cs`
- `Robust.Shared/Network/Messages/MsgMapStrServerHandshake.cs`
- `Robust.Shared/Network/Messages/MsgMapStrStrings.cs`
- `Robust.Shared/Network/Transfer/TransferImplLidgren.cs`
- `Robust.Client/Network/Transfer/ClientTransferImplWebSocket.cs`
- `Robust.Server/Network/Transfer/ServerTransferImplWebSocket.cs`
- `Robust.Shared/Network/Messages/Transfer/MsgTransferInit.cs`
- `Robust.Shared/Network/Messages/Transfer/MsgTransferAckInit.cs`
- `Robust.Shared/Network/Messages/MsgPlayerList.cs`
- `Robust.Shared/Network/Messages/MsgConCmd.cs`
- `Lidgren.Network/NetConnection.Handshake.cs`
- `Lidgren.Network/NetReliableSenderChannel.cs`
- `Lidgren.Network/NetReliableOrderedReceiver.cs`
- `Lidgren.Network/NetReliableUnorderedReceiver.cs`
- `Lidgren.Network/NetPeer.Fragmentation.cs`
- `Lidgren.Network/NetFragmentationHelper.cs`

References:

- https://github.com/space-wizards/RobustToolbox
- https://github.com/space-wizards/SpaceWizards.Lidgren.Network
- https://github.com/Space-Wizards-Federation/netserializer

Compatibility must be checked against the exact engine revision of the server.
No live public-server end-to-end test has been performed; the automated tests
use local fake peers/sessions.
