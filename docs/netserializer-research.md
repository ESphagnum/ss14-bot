# NetSerializer / GameState research notes

## Confirmed message boundary

RobustToolbox `MsgState.ReadFromBuffer` reads two signed variable-length 32-bit integers:
1. uncompressed GameState byte length;
2. compressed byte length (zero means raw bytes).

For a compressed message, the second value is the exact Zstandard frame length. The decompressed stream is passed directly to `IRobustSerializer.DeserializeDirect<GameState>`. There is no additional GameState type ID at the root.

The existing `decode_msg_state` function implements only this envelope and intentionally does not parse the returned bytes as a GameState.

## GameState data model

The current RobustToolbox source declares the following fields in `GameState`:
- `GameTick FromSequence`
- `GameTick ToSequence`
- `uint LastProcessedInput`
- `NetListAsArray<EntityState> EntityStates`
- `NetListAsArray<SessionState> PlayerStates`
- `NetListAsArray<NetEntity> EntityDeletions`

`EntityState` contains:
- `NetEntity NetEntity`
- `NetListAsArray<ComponentChange> ComponentChanges`
- `GameTick EntityLastModified`
- optional `HashSet<ushort> NetComponents`

`ComponentChange` contains a nullable `IComponentState State`, `ushort NetID`, and `GameTick LastModifiedTick`.

`SessionState` carries a `NetUserId UserId`, name, status, and nullable `NetEntity ControlledEntity`. The client can resolve its controlled entity by matching the login UUID to `SessionState.UserId`; the entity can arrive in the same or a later state packet.

## NetSerializer type map: critical compatibility constraint

RobustToolbox initializes NetSerializer from every type marked `[NetSerializable]`, sorted by `Type.FullName` using ordinal/invariant string ordering, then adds a small set of always-serializable math types. It also registers custom serializers, including:
- mapped strings;
- math types;
- component delta states;
- formatted strings;
- unsafe/safe float handling depending on serializer flags.

NetSerializer assigns type IDs while traversing the type graph. The IDs are not simply hashes of names and cannot safely be guessed from a few known types. The serializer's SHA-256 manifest includes each assigned type ID and its full type name. The Robust mapped-string handshake is a separate mapping and does not provide this NetSerializer type map.

Consequently, a working GameState decoder must be tied to a specific compatible RobustToolbox + game-content build, or be given a verified type-map/schema manifest for that build. The serializer hash should be checked before decoding any object state.

## Session/entity model added in this branch

`ss14_entities.py` now models `SessionState` and resolves the local controlled entity using the login UUID. `EntityWorld.local_player_spawned` distinguishes a known controlled-entity reference from an entity that has actually appeared in the local PVS snapshot.

This is still a normalized in-memory model, not a byte-level NetSerializer implementation. Component state objects remain opaque until their versioned schemas and custom serializers are available.

## Target build: DeadSpace14 Fobos (f1)

The supported target for this client is intentionally narrowed to the DeadSpace14 Fobos main server selected by the project owner: `f1.deadspace14.net`. Titan and other DeadSpace14 servers are out of scope unless explicitly added later.

Repository investigation found:
- `dead-space-server/dead-space-14` identifies itself as the source repository for the Fobos build.
- Its `.gitmodules` config points the `RobustToolbox` submodule at `https://github.com/dead-space-server/RobustToolbox.git` and names the `deadspace` branch.
- The current tip of that engine branch resolves to commit `6ef44de5317a82f32643c94dade705d16bbce6ce`, whose merge message says it updates the engine to v297.0.1.
- Important: the branch tip is not automatically proof of the exact gitlink commit pinned by the Fobos content checkout used by the live server. Before generating the decoder manifest, resolve the submodule gitlink at the exact Fobos content revision/build deployed to f1, and verify that the live server is running that build.

This scope lets us implement a single verified protocol profile rather than a speculative multi-version SS14 decoder. The eventual manifest should record at minimum the Fobos content commit, RobustToolbox gitlink commit, engine version, serializer hash, and generated NetSerializer type-ID map.

## Next implementation step

1. Pin the target server's RobustToolbox and content commit/build.
2. Obtain or generate the exact NetSerializer type map and its SHA-256 manifest from that build.
3. Implement bounded primitive, object, array, collection, nullable, enum, and custom mapped-string readers.
4. Implement Robust's custom `IComponentState` / delta-state serializer.
5. Add captured MsgState fixtures from that exact build and verify decoded GameState fields against the server's own serializer output.
