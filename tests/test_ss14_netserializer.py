import pytest

from ss14_netserializer import (
    FOBOS_CONTENT_COMMIT,
    FOBOS_NETSERIALIZER_VERSION,
    FOBOS_ROBUSTTOOLBOX_COMMIT,
    NetSerializerError,
    NetSerializerGameStateDecoder,
    NetSerializerManifest,
)
from ss14_wire import BitWriter


GAME_STATE = "Robust.Shared.GameStates.GameState"
ENTITY_STATE = "Robust.Shared.GameObjects.EntityState"
COMPONENT_CHANGE = "Robust.Shared.GameObjects.ComponentChange"
NET_ENTITY = "Robust.Shared.GameObjects.NetEntity"
GAME_TICK = "Robust.Shared.Timing.GameTick"
SESSION_STATE = "Robust.Shared.GameStates.SessionState"
NETLIST_ENTITY = "NetSerializer.NetListAsArray<NetEntity>"
NETLIST_ENTITY_STATE = "NetSerializer.NetListAsArray<EntityState>"
NETLIST_COMPONENT_CHANGE = "NetSerializer.NetListAsArray<ComponentChange>"
NETLIST_SESSION = "NetSerializer.NetListAsArray<SessionState>"
HASHSET_USHORT = "System.Collections.Generic.HashSet<System.UInt16>"


def type_schema(type_id, name, serializer, *, direct=False, element=None, fields=(), subtypes=(), enum_underlying=None):
    return {
        "id": type_id,
        "fullName": name,
        "assemblyQualifiedName": name,
        "serializer": serializer,
        "canCallDirect": direct,
        "elementType": element,
        "fields": list(fields),
        "subtypes": list(subtypes),
        "enumUnderlyingType": enum_underlying,
    }


def field(name, field_type, direct=True):
    return {
        "name": name,
        "type": field_type,
        "full_name": field_type,
        "direct": direct,
    }


def manifest():
    schemas = [
        type_schema(1, "System.Object", "NetSerializer.ObjectSerializer"),
        type_schema(
            2,
            ENTITY_STATE,
            "NetSerializer.GenericSerializer",
            fields=[
                field("<ComponentChanges>k__BackingField", NETLIST_COMPONENT_CHANGE),
                field("EntityLastModified", GAME_TICK),
                field("NetComponents", HASHSET_USHORT),
                field("NetEntity", NET_ENTITY),
            ],
        ),
        type_schema(
            3,
            GAME_STATE,
            "NetSerializer.GenericSerializer",
            fields=[
                field("EntityDeletions", NETLIST_ENTITY),
                field("EntityStates", NETLIST_ENTITY_STATE),
                field("ForceSendReliably", "System.Boolean"),
                field("FromSequence", GAME_TICK),
                field("LastProcessedInput", "System.UInt32"),
                field("PlayerStates", NETLIST_SESSION),
                field("ToSequence", GAME_TICK),
            ],
        ),
        type_schema(
            4,
            NET_ENTITY,
            "NetSerializer.GenericSerializer",
            direct=True,
            fields=[field("Id", "System.Int32")],
        ),
        type_schema(
            5,
            GAME_TICK,
            "NetSerializer.GenericSerializer",
            direct=True,
            fields=[field("Value", "System.UInt32")],
        ),
        type_schema(
            6,
            COMPONENT_CHANGE,
            "NetSerializer.GenericSerializer",
            direct=True,
            fields=[
                field("LastModifiedTick", GAME_TICK),
                field("NetID", "System.UInt16"),
                field("State", "Robust.Shared.GameObjects.IComponentState", direct=False),
            ],
        ),
        type_schema(7, SESSION_STATE, "NetSerializer.GenericSerializer"),
        type_schema(
            8,
            NETLIST_ENTITY,
            "Robust.Shared.Serialization.NetListAsArraySerializer",
            direct=True,
            element=NET_ENTITY,
        ),
        type_schema(
            9,
            NETLIST_ENTITY_STATE,
            "Robust.Shared.Serialization.NetListAsArraySerializer",
            direct=True,
            element=ENTITY_STATE,
        ),
        type_schema(
            10,
            NETLIST_COMPONENT_CHANGE,
            "Robust.Shared.Serialization.NetListAsArraySerializer",
            direct=True,
            element=COMPONENT_CHANGE,
        ),
        type_schema(
            11,
            NETLIST_SESSION,
            "Robust.Shared.Serialization.NetListAsArraySerializer",
            direct=True,
            element=SESSION_STATE,
        ),
        type_schema(
            12,
            HASHSET_USHORT,
            "NetSerializer.HashSetSerializer",
            direct=True,
            element="System.UInt16",
            subtypes=["System.UInt32", "System.UInt16[]"],
        ),
        type_schema(13, "System.Boolean", "NetSerializer.PrimitivesSerializer", direct=True),
        type_schema(14, "System.UInt32", "NetSerializer.PrimitivesSerializer", direct=True),
        type_schema(15, "System.Int32", "NetSerializer.PrimitivesSerializer", direct=True),
        type_schema(16, "System.UInt16", "NetSerializer.PrimitivesSerializer", direct=True),
    ]
    return {
        "format": "ss14-netserializer-type-map-v1",
        "target": {
            "contentCommit": FOBOS_CONTENT_COMMIT,
            "robustToolboxCommit": FOBOS_ROBUSTTOOLBOX_COMMIT,
            "netSerializerVersion": FOBOS_NETSERIALIZER_VERSION,
        },
        "serializerSha256": "0" * 64,
        "types": schemas,
    }


def encode_game_state():
    writer = BitWriter()
    # GameState field order is ordinal by FieldInfo.Name, not source order.
    writer.write_varuint32(1)  # EntityDeletions: empty NetListAsArray<NetEntity>
    writer.write_varuint32(2)  # EntityStates: one entry
    writer.write_varuint32(2)  # Polymorphic EntityState type ID
    writer.write_varuint32(1)  # ComponentChanges: empty NetListAsArray<ComponentChange>
    writer.write_varuint32(100)  # EntityLastModified.Value
    writer.write_varuint32(0)  # NetComponents: null HashSet -> ObjectSerializer null
    writer.write_varint32(77)  # NetEntity.Id
    writer.write_bytes(b"\x01")  # ForceSendReliably
    writer.write_varuint32(0)  # FromSequence.Value
    writer.write_varuint32(10)  # LastProcessedInput
    writer.write_varuint32(1)  # PlayerStates: empty NetListAsArray<SessionState>
    writer.write_varuint32(101)  # ToSequence.Value
    return writer.finish()


def test_read_real_game_state_fields_with_type_id_and_sorted_field_order():
    decoder = NetSerializerGameStateDecoder(manifest())
    state = decoder.decode_game_state(encode_game_state())

    assert state.from_sequence == 0
    assert state.to_sequence == 101
    assert state.last_processed_input == 10
    assert state.force_send_reliably is True
    assert len(state.entity_states) == 1
    entity = state.entity_states[0]
    assert entity.net_entity.id == 77
    assert entity.entity_last_modified_tick == 100
    assert entity.component_changes == ()
    assert entity.net_components is None
    assert state.player_states == ()
    assert state.entity_deletions == ()


def test_manifest_rejects_non_fobos_content_commit():
    value = manifest()
    value["target"]["contentCommit"] = "0" * 40
    with pytest.raises(NetSerializerError, match="content commit mismatch"):
        NetSerializerManifest.load(value)


def test_invalid_boolean_reports_payload_offset_and_serializer_path():
    decoder = NetSerializerGameStateDecoder(manifest())
    payload = bytearray(encode_game_state())
    # In this minimal GameState fixture ForceSendReliably is byte offset 8.
    payload[8] = 0xEA

    with pytest.raises(
        NetSerializerError,
        match=r"Invalid Boolean value 234 at payload byte offset 8.*ForceSendReliably",
    ):
        decoder.decode_game_state(bytes(payload))


def test_unknown_polymorphic_type_id_fails_closed():
    decoder = NetSerializerGameStateDecoder(manifest())
    body = bytearray(encode_game_state())
    # EntityState is the first polymorphic object in the payload. Replace ID 2
    # with an ID that is not present in the generated type map.
    body[2] = 0x7F
    with pytest.raises(NetSerializerError, match="Unknown NetSerializer type ID"):
        decoder.decode_game_state(bytes(body))


def test_game_state_trailing_bytes_are_rejected():
    decoder = NetSerializerGameStateDecoder(manifest())
    with pytest.raises(NetSerializerError, match="unread bytes"):
        decoder.decode_game_state(encode_game_state() + b"\x00")


def test_manifest_loader_accepts_csharp_pascal_case_schema():
    source = manifest()
    schema_key_map = {
        "id": "Id",
        "fullName": "FullName",
        "assemblyQualifiedName": "AssemblyQualifiedName",
        "assembly": "Assembly",
        "serializer": "Serializer",
        "canCallDirect": "CanCallDirect",
        "isValueType": "IsValueType",
        "isArray": "IsArray",
        "isEnum": "IsEnum",
        "isSealed": "IsSealed",
        "elementType": "ElementType",
        "elementFullName": "ElementFullName",
        "subtypes": "Subtypes",
        "enumUnderlyingType": "EnumUnderlyingType",
        "fields": "Fields",
        "deltaFields": "DeltaFields",
    }
    pascal = {
        "Format": source["format"],
        "Target": {
            "ContentCommit": source["target"]["contentCommit"],
            "RobustToolboxCommit": source["target"]["robustToolboxCommit"],
            "NetSerializerVersion": source["target"]["netSerializerVersion"],
        },
        "SerializerSha256": source["serializerSha256"],
        "RootTypes": [],
        "HashManifest": [],
        "Types": [
            {schema_key_map[key]: value for key, value in schema.items() if key in schema_key_map}
            for schema in source["types"]
        ],
    }

    loaded = NetSerializerManifest.load(pascal)
    assert loaded.types_by_id[3]["fullName"] == GAME_STATE
    assert loaded.schema_for(GAME_STATE)["id"] == 3
