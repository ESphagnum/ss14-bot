"""Version-neutral Entity System state model for RobustToolbox.

The wire decoder is deliberately separate: component state payloads require the
server's NetSerializer type map and content assembly.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID


class EntityStateError(ValueError):
    """Invalid or inconsistent entity state."""


class StateSequenceError(EntityStateError):
    """A delta does not match the world's current sequence."""


@dataclass(frozen=True, order=True, slots=True)
class NetEntity:
    id: int

    # RobustToolbox uses this bit to mark client-side entity IDs.
    CLIENT_ENTITY = 2 << 29

    def __post_init__(self):
        if isinstance(self.id, bool) or not isinstance(self.id, int) or not -(1 << 31) <= self.id < (1 << 31):
            raise ValueError("NetEntity ID must fit signed int32")

    @property
    def valid(self) -> bool:
        return self.id > 0

    @property
    def is_client_side(self) -> bool:
        return (self.id & self.CLIENT_ENTITY) == self.CLIENT_ENTITY


@dataclass(frozen=True, slots=True)
class ComponentChange:
    net_id: int
    state: Any | None
    last_modified_tick: int = 0

    def __post_init__(self):
        if isinstance(self.net_id, bool) or not isinstance(self.net_id, int) or not 0 <= self.net_id <= 65535:
            raise ValueError("component ID must fit uint16")
        _tick(self.last_modified_tick, "component tick")


@dataclass(frozen=True, slots=True)
class EntityState:
    net_entity: NetEntity | int
    component_changes: tuple[ComponentChange, ...] = ()
    entity_last_modified_tick: int = 0
    net_components: frozenset[int] | None = None

    def __post_init__(self):
        object.__setattr__(self, "net_entity", _entity(self.net_entity))
        object.__setattr__(self, "component_changes", tuple(self.component_changes))
        _tick(self.entity_last_modified_tick, "entity tick")
        if self.net_components is not None:
            ids = frozenset(self.net_components)
            if any(isinstance(i, bool) or not isinstance(i, int) or not 0 <= i <= 65535 for i in ids):
                raise ValueError("NetComponents IDs must fit uint16")
            object.__setattr__(self, "net_components", ids)


@dataclass(frozen=True, slots=True)
class SessionState:
    """Session snapshot carried alongside entities in Robust GameState."""
    user_id: UUID | str
    name: str
    status: int
    controlled_entity: NetEntity | int | None = None
    ping: int = 0

    def __post_init__(self):
        try:
            value = self.user_id if isinstance(self.user_id, UUID) else UUID(str(self.user_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("SessionState user_id must be a UUID") from exc
        object.__setattr__(self, "user_id", value)
        if not isinstance(self.name, str):
            raise TypeError("SessionState name must be a string")
        if isinstance(self.status, bool) or not isinstance(self.status, int) or not 0 <= self.status <= 255:
            raise ValueError("SessionState status must fit uint8")
        if self.controlled_entity is not None:
            object.__setattr__(self, "controlled_entity", _entity(self.controlled_entity))


@dataclass(frozen=True, slots=True)
class GameState:
    from_sequence: int
    to_sequence: int
    last_processed_input: int = 0
    entity_states: tuple[EntityState, ...] = ()
    player_states: tuple[Any, ...] = ()
    entity_deletions: tuple[NetEntity | int, ...] = ()
    force_send_reliably: bool = False

    def __post_init__(self):
        _tick(self.from_sequence, "from_sequence")
        _tick(self.to_sequence, "to_sequence")
        _tick(self.last_processed_input, "last_processed_input")
        object.__setattr__(self, "entity_states", tuple(self.entity_states))
        object.__setattr__(self, "player_states", tuple(self.player_states))
        object.__setattr__(self, "entity_deletions", tuple(_entity(x) for x in self.entity_deletions))

    @property
    def is_full_state(self) -> bool:
        return self.from_sequence == 0


@dataclass(frozen=True, slots=True)
class ComponentSnapshot:
    state: Any
    last_modified_tick: int


@dataclass(slots=True)
class EntityRecord:
    net_entity: NetEntity
    components: dict[int, ComponentSnapshot] = field(default_factory=dict)
    last_modified_tick: int = 0
    in_pvs: bool = True

    def clone(self):
        return EntityRecord(self.net_entity, dict(self.components), self.last_modified_tick, self.in_pvs)


@dataclass(frozen=True, slots=True)
class StateApplyResult:
    from_sequence: int
    to_sequence: int
    full_state: bool
    created_entities: tuple[NetEntity, ...]
    updated_entities: tuple[NetEntity, ...]
    deleted_entities: tuple[NetEntity, ...]
    added_components: tuple[tuple[NetEntity, int], ...]
    updated_components: tuple[tuple[NetEntity, int], ...]
    removed_components: tuple[tuple[NetEntity, int], ...]


class EntityWorld:
    """Transactional PVS entity store with session-to-controlled-entity tracking."""

    def __init__(self):
        self._entities: dict[NetEntity, EntityRecord] = {}
        self.sequence: int | None = None
        self.last_processed_input = 0
        self.player_states: tuple[Any, ...] = ()
        self.sessions: dict[UUID, SessionState] = {}
        self.local_user_id: UUID | None = None
        self.local_player: NetEntity | None = None

    @property
    def entities(self):
        return {key: value.clone() for key, value in self._entities.items()}

    @property
    def local_player_spawned(self) -> bool:
        """True once the local session's controlled entity is present in the PVS world."""
        return self.local_player is not None and self.local_player in self._entities

    def __len__(self):
        return len(self._entities)

    def get_entity(self, entity):
        value = self._entities.get(_entity(entity))
        return value.clone() if value else None

    def get_component(self, entity, net_id):
        value = self._entities.get(_entity(entity))
        component = value.components.get(net_id) if value else None
        return component.state if component else None

    def reset(self):
        self._entities.clear()
        self.sequence = None
        self.last_processed_input = 0
        self.player_states = ()
        self.sessions.clear()
        self.local_player = None

    def set_local_user_id(self, user_id: UUID | str | None):
        self.local_user_id = None if user_id is None else (
            user_id if isinstance(user_id, UUID) else UUID(str(user_id))
        )
        self._refresh_local_player()

    def _refresh_local_player(self):
        if self.local_user_id is None:
            return
        session = self.sessions.get(self.local_user_id)
        self.local_player = session.controlled_entity if session else None

    def apply(self, state: GameState) -> StateApplyResult:
        if not isinstance(state, GameState):
            raise TypeError("state must be GameState")
        _validate_state(state)
        full = state.is_full_state
        if not full:
            if self.sequence is None or state.from_sequence != self.sequence:
                raise StateSequenceError(
                    f"delta base {state.from_sequence} does not match world sequence {self.sequence}"
                )

        staged = {} if full else dict(self._entities)
        staged_sessions = {} if full else dict(self.sessions)
        created, updated, deleted = [], [], []
        added, changed, removed = [], [], []

        for item in state.entity_states:
            entity = item.net_entity
            old = staged.get(entity)
            fresh = old is None
            record = EntityRecord(entity) if fresh else old.clone()
            record.in_pvs = True
            record.last_modified_tick = item.entity_last_modified_tick

            # NetComponents is sent when the server needs to reconcile the
            # recipient's component set after one or more removals.
            if item.net_components is not None:
                for cid in tuple(record.components):
                    if cid not in item.net_components:
                        record.components.pop(cid)
                        removed.append((entity, cid))

            for change in item.component_changes:
                before = record.components.get(change.net_id)
                if change.state is None:
                    if before is not None:
                        record.components.pop(change.net_id)
                        removed.append((entity, change.net_id))
                else:
                    record.components[change.net_id] = ComponentSnapshot(
                        change.state, change.last_modified_tick
                    )
                    (added if before is None else changed).append((entity, change.net_id))

            staged[entity] = record
            (created if fresh else updated).append(entity)

        for entity in state.entity_deletions:
            if staged.pop(entity, None) is not None:
                deleted.append(entity)

        for player in state.player_states:
            if isinstance(player, SessionState):
                staged_sessions[player.user_id] = player

        self._entities = staged
        self.sessions = staged_sessions
        self.sequence = state.to_sequence
        self.last_processed_input = state.last_processed_input
        self.player_states = state.player_states
        self._refresh_local_player()

        return StateApplyResult(
            state.from_sequence, state.to_sequence, full, tuple(created), tuple(updated),
            tuple(deleted), tuple(added), tuple(changed), tuple(removed)
        )

    def apply_pvs_leave(self, entities):
        result = []
        for value in entities:
            entity = _entity(value)
            record = self._entities.get(entity)
            if record and record.in_pvs:
                record.in_pvs = False
                result.append(entity)
        return tuple(result)

    def set_local_player(self, entity):
        """Manually set a local controlled entity when no SessionState is available."""
        self.local_player = None if entity is None else _entity(entity)


def _entity(value):
    return value if isinstance(value, NetEntity) else NetEntity(value)


def _tick(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name} must be uint32")


def _validate_state(state):
    ids, deleted = set(), set(state.entity_deletions)
    if len(deleted) != len(state.entity_deletions):
        raise EntityStateError("duplicate entity deletion")
    session_ids = set()
    for player in state.player_states:
        if isinstance(player, SessionState):
            if player.user_id in session_ids:
                raise EntityStateError("duplicate SessionState user_id")
            session_ids.add(player.user_id)
    for item in state.entity_states:
        entity = item.net_entity
        if entity in ids or entity in deleted:
            raise EntityStateError("duplicate or simultaneously updated/deleted entity")
        ids.add(entity)
        changes = [c.net_id for c in item.component_changes]
        if len(changes) != len(set(changes)):
            raise EntityStateError("duplicate component change")
        if item.net_components is not None and any(
            c.state is not None and c.net_id not in item.net_components
            for c in item.component_changes
        ):
            raise EntityStateError("changed component missing from NetComponents")
