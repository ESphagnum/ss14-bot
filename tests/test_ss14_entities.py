import pytest
from uuid import UUID
from ss14_entities import (
    ComponentChange, EntityState, EntityWorld, GameState, NetEntity,
    SessionState, StateSequenceError, EntityStateError,
)

LOCAL = UUID("12345678-1234-5678-1234-567812345678")


def test_full_then_delta_add_update_remove_delete():
    world = EntityWorld()
    world.apply(GameState(0, 10, entity_states=(
        EntityState(5, (ComponentChange(1, "a"), ComponentChange(2, "b"))),
    )))
    result = world.apply(GameState(10, 11, entity_states=(
        EntityState(5, (
            ComponentChange(1, "new"),
            ComponentChange(2, None),
            ComponentChange(3, "c"),
        ), net_components=frozenset({1, 3})),
    )))
    assert result.updated_components == ((NetEntity(5), 1),)
    assert result.added_components == ((NetEntity(5), 3),)
    assert result.removed_components == ((NetEntity(5), 2),)
    assert world.get_component(5, 1) == "new"
    assert world.apply(GameState(11, 12, entity_deletions=(5,))).deleted_entities == (NetEntity(5),)


def test_delta_sequence_is_checked_transactionally():
    world = EntityWorld()
    world.apply(GameState(0, 4, entity_states=(EntityState(1),)))
    with pytest.raises(StateSequenceError):
        world.apply(GameState(3, 5, entity_states=(EntityState(2),)))
    assert world.sequence == 4 and world.get_entity(2) is None


def test_full_state_replaces_pvs_snapshot():
    world = EntityWorld()
    world.apply(GameState(0, 1, entity_states=(EntityState(1), EntityState(2))))
    world.apply(GameState(0, 9, entity_states=(EntityState(2),)))
    assert world.get_entity(1) is None and world.get_entity(2) is not None


def test_pvs_leave_is_not_entity_deletion():
    world = EntityWorld()
    world.apply(GameState(0, 1, entity_states=(EntityState(7),)))
    assert world.apply_pvs_leave([7]) == (NetEntity(7),)
    assert world.get_entity(7).in_pvs is False and len(world) == 1


def test_duplicate_changes_rejected():
    with pytest.raises(EntityStateError):
        EntityWorld().apply(GameState(0, 1, entity_states=(
            EntityState(1, (ComponentChange(2, "a"), ComponentChange(2, "b"))),
        )))


def test_session_state_resolves_local_controlled_entity_before_spawn():
    world = EntityWorld()
    world.set_local_user_id(LOCAL)
    world.apply(GameState(0, 1, player_states=(
        SessionState(LOCAL, "bot", 1, controlled_entity=42),
    )))
    assert world.local_player == NetEntity(42)
    assert not world.local_player_spawned
    world.apply(GameState(1, 2, entity_states=(EntityState(42),)))
    assert world.local_player_spawned


def test_session_state_delta_updates_controlled_entity():
    world = EntityWorld()
    world.set_local_user_id(LOCAL)
    world.apply(GameState(0, 1, player_states=(
        SessionState(LOCAL, "bot", 1, controlled_entity=42),
    )))
    world.apply(GameState(1, 2, player_states=(
        SessionState(LOCAL, "bot", 1, controlled_entity=43),
    )))
    assert world.local_player == NetEntity(43)


def test_net_entity_invalid_zero_and_client_side_marker():
    assert not NetEntity(0).valid
    assert NetEntity(NetEntity.CLIENT_ENTITY | 7).is_client_side


def test_duplicate_session_entries_rejected():
    with pytest.raises(EntityStateError):
        EntityWorld().apply(GameState(0, 1, player_states=(
            SessionState(LOCAL, "a", 1),
            SessionState(LOCAL, "b", 1),
        )))
