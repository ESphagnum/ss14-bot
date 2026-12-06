import pytest
from ss14_entities import (ComponentChange, EntityState, EntityWorld, GameState, NetEntity,
                           StateSequenceError, EntityStateError)

def test_full_then_delta_add_update_remove_delete():
    world = EntityWorld()
    world.apply(GameState(0, 10, entity_states=(EntityState(5, (ComponentChange(1, "a"), ComponentChange(2, "b"))),)))
    result = world.apply(GameState(10, 11, entity_states=(EntityState(5, (ComponentChange(1, "new"), ComponentChange(2, None), ComponentChange(3, "c")), net_components=frozenset({1,3})),)))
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
        EntityWorld().apply(GameState(0, 1, entity_states=(EntityState(1, (ComponentChange(2, "a"), ComponentChange(2, "b"))),)))
