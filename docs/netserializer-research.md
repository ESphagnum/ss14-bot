# Fobos NetSerializer / GameState protocol profile

## Build lock

The target profile is the public Fobos source snapshot below, not the moving
`deadspace` branch tip:

| Item | Pinned value |
|---|---|
| Content repository | `dead-space-server/dead-space-14` |
| Content commit | `6bc1d4c1476ff80aea62ad6a4e483c87de2896a4` |
| Engine repository | `dead-space-server/RobustToolbox` |
| Engine submodule gitlink | `26575cdb37178f55f33ac40e277770e3c0e9784b` |
| NetSerializer package | `SpaceWizards.NetSerializer 1.1.1` |
| Target endpoint | `f1.deadspace14.net` |

At the pinned content commit, `.gitmodules` names the `deadspace` branch,
but the gitlink stored in the Fobos tree is
`26575cdb37178f55f33ac40e277770e3c0e9784b`. The branch head
`6ef44de5317a82f32643c94dade705d16bbce6ce` is not the gitlink and must not be
substituted for it.

This pins the public Fobos source checkout. It does **not** by itself prove
that the live f1 process currently runs this exact content build. Before
treating the generated manifest as live-server verified, compare its
`serializerSha256` with the `Serializer Types Hash` emitted by the server
running on f1. The NetSerializer hash is distinct from the Robust mapped-string
package hash.

## MsgState envelope

At the pinned engine commit, `MsgState.ReadFromBuffer` reads two signed
variable-length 32-bit integers:

1. uncompressed GameState byte length;
2. compressed byte length (zero means raw bytes).

For Fobos, the declared uncompressed length must be positive and no greater
than `20 * 1024 * 1024`. When compressed length is positive, exactly that many
bytes are passed to Zstandard decompression. The resulting stream is handed
directly to `DeserializeDirect<GameState>`; the root GameState has no leading
NetSerializer type ID.

`ss14_msg_state.py` now applies the 20 MiB Fobos bound. It still only unwraps
the envelope; `ss14_netserializer.py` performs the versioned GameState decode.

## GameState layout

The pinned `Robust.Shared.GameStates.GameState` contains:

- `bool ForceSendReliably`
- `GameTick FromSequence`
- `GameTick ToSequence`
- `uint LastProcessedInput`
- `NetListAsArray<EntityState> EntityStates`
- `NetListAsArray<SessionState> PlayerStates`
- `NetListAsArray<NetEntity> EntityDeletions`

The `PayloadSize` property has a `[field:NonSerialized]` backing field, so it
is not part of the NetSerializer payload.

NetSerializer's `GenericSerializer` obtains instance fields via
`Helpers.GetFieldInfos`: base fields first, then each declaring type's fields
sorted by `FieldInfo.Name` with `StringComparer.Ordinal`, excluding
`NotSerialized` fields. Thus GameState's wire field order is:

1. `EntityDeletions`
2. `EntityStates`
3. `ForceSendReliably`
4. `FromSequence`
5. `LastProcessedInput`
6. `PlayerStates`
7. `ToSequence`

This is not source declaration order. Auto-property backing fields in
`EntityState` and `SessionState` also participate in the ordinal field sort.

### Entity and session records

`EntityState` carries a `NetEntity`, a `NetListAsArray<ComponentChange>`,
`GameTick EntityLastModified`, and nullable `HashSet<ushort> NetComponents`.

`ComponentChange` carries nullable `IComponentState State`, `ushort NetID`,
and `GameTick LastModifiedTick`. Its generic-serializer field order is
`LastModifiedTick`, `NetID`, `State`.

`SessionState` carries `NetUserId UserId`, `string Name`,
`SessionStatus Status`, obsolete `short Ping`, and nullable
`NetEntity ControlledEntity`. Auto-property backing fields are serialized
too. The local controlled entity is resolved by matching the login UUID to
`SessionState.UserId`; the entity can appear in the same or a later PVS
state.

## NetSerializer type map and custom serializers

RobustSerializer builds its root type set from the loaded
`[NetSerializable]` types discovered by the server ReflectionManager. It sorts
by `Type.FullName` using `StringComparer.InvariantCulture`, then appends
`Robust.Shared.Maths.Vector2i` and `System.Numerics.Vector2`. NetSerializer
traverses the resulting graph and assigns numeric IDs; these IDs are not
hashes and cannot be inferred from a short list of GameState types.

At this engine revision, RobustSerializer installs custom serializers in this
order:

1. `RobustMappedStringSerializer`
2. `NetMathSerializer`
3. `NetBitArraySerializer`
4. `NetComponentDeltaStateSerializer`
5. `NetFormattedStringSerializer`
6. `NetUnsafeFloatSerializer`
7. `NetSafeFloatSerializer` only when `FloatFlags.RemoveReadNan` is enabled

The mapped-string dictionary is a separate runtime handshake. Its entries are
needed to decode mapped `string` values, but they do not supply NetSerializer
type IDs.

The pinned build produced **3,466 root NetSerializable types** and **4,527
entries in the traversed type map**. Its serializer type hash is
`362DCA851B491CEE585DCE813CAB45858A158DCFA22368B760AA28366847F00A`.
The generated IDs include `GameState = 153`, `EntityState = 159`,
`SessionState = 151`, `ComponentChange = 164`, `NetEntity = 28`, and
`GameTick = 70`. These IDs are meaningful only with this exact type hash and
assembly set.

`tools/FobosTypeMapDump` instantiates the pinned NetSerializer package,
recreates the server ReflectionManager discovery and root ordering from the
built Fobos assemblies, then writes both the ID table and field/custom
serializer schema. The `.github/workflows/fobos-netserializer-manifest.yml`
workflow checks the two git SHAs before building the pinned content source and
generating `data/fobos/netserializer-map.json`. The generated file records
the serializer SHA and assembly set.

Primitive booleans are one byte in the pinned NetSerializer implementation.
Its `ReadPrimitive(Stream, out bool)` assigns `b != 0`, so **all non-zero
bytes decode as true**; it does not reject values above 1. The Python decoder
must preserve that behavior (including values such as `0xEA`) rather than
treating them as malformed.

The Python reader is fail-closed. It rejects unknown type IDs, missing mapped
strings, unsupported serializer kinds, excessive collection lengths, and
trailing bytes. NetSerializer object values have no generic enclosing length,
so an unknown component type cannot safely be skipped.

## Verification status

- Source pins and serializer implementation: inspected at the exact public
  gitlink.
- Type-map generator: compiled and executed against the pinned server assemblies.
- Pinned `Content.Server` build and manifest generation: succeeded in GitHub
  Actions; the artifact contains the full 4,527-entry map.
- Python decoder: 83 tests pass in CI. The generated-manifest fixture also
  decodes a payload using the actual `GameState` and `EntityState` IDs.
- Advertised F1 source parity: the public server-monitor snapshot used for
  [parity run #2](https://github.com/ESphagnum/ss14-bot/actions/runs/47692458831)
  advertised content commit
  `3d26a38abfc14a89caab00439c42f41cd84e9359`. CI built that exact revision
  with RobustToolbox gitlink
  `26575cdb37178f55f33ac40e277770e3c0e9784b` and compared its generated
  manifest to the checked-in manifest from content commit
  `6bc1d4c1476ff80aea62ad6a4e483c87de2896a4`. Both have 3,466 root
  NetSerializable types and the identical serializer hash:
  `362DCA851B491CEE585DCE813CAB45858A158DCFA22368B760AA28366847F00A`.
  This confirms source-level serializer parity for these two content
  revisions when built against the same engine gitlink.
- Current advertised F1 snapshot (checked 2026-12-07): the live
  [ss14.info F1 monitor page](https://ss14.info/servers/152-mertvyi-kosmos-gorizont-hrp-tts)
  identifies the endpoint as `ss14s://f1.deadspace14.net`, reports engine
  version `297.0.1`, and lists build `3d26a38abfc1`. The full source commit
  is `3d26a38abfc14a89caab00439c42f41cd84e9359`. This is the exact revision
  already rebuilt and compared successfully in
  [parity run #2](https://github.com/ESphagnum/ss14-bot/actions/runs/47692458831):
  3,466 root NetSerializable types and the same serializer hash
  `362DCA851B491CEE585DCE813CAB45858A158DCFA22368B760AA28366847F00A`.
  The advertised-build workflow is now pinned to this currently listed F1
  revision and will repeat the comparison on the current PR head.
- The previously checked `0d86b9de0b280d473a5abdf85bedb4cf7d9e845f`
  revision remains a valid source-level comparison from
  [parity run #5](https://github.com/ESphagnum/ss14-bot/actions/runs/47693223881),
  but it is no longer treated as the current F1 target: the monitor currently
  lists it for the separate F3/Deymos endpoint, not F1.
- Live runtime verification is still pending: compare the generated hash above
  with the `Serializer Types Hash` printed by the actual running F1 process.
  The public source-parity result does not prove which commit the live process
  has currently loaded.
- Captured live `MsgState` packet and end-to-end component-state cross-check:
  not yet available.


## Client integration

`SS14HeadlessClient` now accepts `netserializer_manifest=` (a JSON path or
already-loaded manifest). It also auto-loads
`data/fobos/netserializer-map.json` when that file exists in the checkout.
After login, it passes the mapped-string package from the completed bootstrap
handshake into `NetSerializerGameStateDecoder`. Incoming `MsgState` messages
are unwrapped, decompressed, decoded as a direct `GameState`, applied to
`EntityWorld`, and emitted through the `game_state` and `state_applied`
events. Without a local manifest, the client retains the previous raw-message
behavior.

Example:

```python
client = SS14HeadlessClient(
    credentials,
    netserializer_manifest="data/fobos/netserializer-map.json",
)
client.on("game_state", lambda state, apply_result, world: print(
    state.to_sequence, len(world), world.local_player_spawned
))
```

## Important implementation files

- `ss14_msg_state.py`: length/compression envelope.
- `ss14_netserializer.py`: generic NetSerializer reader and normalized
  `GameState` conversion.
- `ss14_entities.py`: transactional PVS entity/session model.
- `tools/FobosTypeMapDump`: build-time type map and schema generator.
- `.github/workflows/fobos-netserializer-manifest.yml`: reproducible pinned
  source build and manifest generation.
