"""Round table conversation state machine.

The animated view is driven by these seven states. `preview_round` walks a
legal path so the UI can show every frame without calling a provider.
"""

from __future__ import annotations

from enum import Enum


class RoundTableState(str, Enum):
    IDLE = "idle"
    TURN_ASSIGNED = "turn_assigned"
    THINKING = "thinking"
    SPEAKING = "speaking"
    HANDOFF = "handoff"
    TOOL_USE = "tool_use"
    DONE = "done"


# Frame copy is the contract the spec and the UI both follow.
# `{seat}` and `{next}` are filled by the client from the event.
FRAME_BEATS = {
    "idle": {
        "order": 1,
        "ms": 900,
        "caption": "The table is quiet.",
        "motion": "Every seat rests outside the rim. A gold token sits in the center. The table glow is steady.",
        "reduced": "The same still layout. No pulsing glow.",
    },
    "turn_assigned": {
        "order": 2,
        "ms": 800,
        "caption": "{seat} has the turn.",
        "motion": "The token travels from the center to that seat. The seat ring lights in its color. The other seats dim.",
        "reduced": "The token appears on that seat with no travel. The ring lights. A text label names the seat.",
    },
    "thinking": {
        "order": 3,
        "ms": 1100,
        "caption": "{seat} is thinking.",
        "motion": "Three dots orbit the avatar. A wash of the seat color falls across the table.",
        "reduced": "Three dots stay fixed beside the avatar. The label reads that the seat is thinking. No orbit.",
    },
    "speaking": {
        "order": 4,
        "ms": 1600,
        "caption": "{seat} is speaking.",
        "motion": "Bars beside the avatar rise and fall. Words stream into the plaque on the table. The plaque shows AI-generated and the provider name.",
        "reduced": "Bars stay still. Words still appear as they arrive. The AI-generated label is shown the same way.",
    },
    "handoff": {
        "order": 5,
        "ms": 900,
        "caption": "Handing off to {next}.",
        "motion": "A comet arcs from the current seat to the next seat.",
        "reduced": "No comet. The label names the seat that is taking the turn.",
    },
    "tool_use": {
        "order": 6,
        "ms": 1000,
        "caption": "{seat} is using a tool.",
        "motion": "A chip labeled with the tool leaves the seat and rests on the rim.",
        "reduced": "The chip appears on the rim with no travel.",
    },
    "done": {
        "order": 7,
        "ms": 800,
        "caption": "The round is done.",
        "motion": "The token returns to the center. Seats brighten back to rest, then the table returns to idle.",
        "reduced": "The token is in the center. The done label shows, then the quiet label. No travel.",
    },
}


ALLOWED: dict[RoundTableState, set[RoundTableState]] = {
    RoundTableState.IDLE: {RoundTableState.TURN_ASSIGNED},
    RoundTableState.TURN_ASSIGNED: {
        RoundTableState.THINKING,
        RoundTableState.HANDOFF,
        RoundTableState.DONE,
    },
    RoundTableState.THINKING: {
        RoundTableState.SPEAKING,
        RoundTableState.TOOL_USE,
        RoundTableState.HANDOFF,
        RoundTableState.DONE,
    },
    RoundTableState.SPEAKING: {
        RoundTableState.TOOL_USE,
        RoundTableState.HANDOFF,
        RoundTableState.DONE,
    },
    RoundTableState.TOOL_USE: {
        RoundTableState.THINKING,
        RoundTableState.DONE,
    },
    RoundTableState.HANDOFF: {
        RoundTableState.TURN_ASSIGNED,
        RoundTableState.DONE,
    },
    RoundTableState.DONE: {RoundTableState.IDLE},
}


class IllegalTransition(Exception):
    def __init__(self, src: RoundTableState, dst: RoundTableState):
        self.src = src
        self.dst = dst
        super().__init__(f"{src.value} -> {dst.value}")


class StateMachine:
    def __init__(self) -> None:
        self.state = RoundTableState.IDLE

    def transition(self, nxt: RoundTableState | str) -> RoundTableState:
        dest = RoundTableState(nxt)
        if dest not in ALLOWED[self.state]:
            raise IllegalTransition(self.state, dest)
        self.state = dest
        return self.state


def preview_round(seats: list[dict]) -> list[dict]:
    """Walk every visual state without calling a provider.

    Two or more seats include `handoff`. One seat still visits the other six.
    The sample line is explicitly a preview, not model output.
    """
    if not seats:
        raise ValueError("Seat someone to preview the table.")
    machine = StateMachine()
    events: list[dict] = []

    def go(nxt: str, **extra) -> None:
        machine.transition(nxt)
        events.append({"type": "state", "state": machine.state.value, "preview": True, **extra})

    first = seats[0]
    seat_fields = {"seat_id": first["id"], "seat_name": first["name"]}
    go("turn_assigned", **seat_fields)
    go("thinking", **seat_fields)
    go(
        "tool_use",
        tool_name="remember_for_table",
        tool_label="Remember for the table",
        **seat_fields,
    )
    go("thinking", **seat_fields)
    go("speaking", sample_text="Motion preview. No provider was called.", **seat_fields)
    if len(seats) > 1:
        nxt = seats[1]
        go(
            "handoff",
            seat_id=nxt["id"],
            seat_name=nxt["name"],
            from_seat_id=first["id"],
            from_seat_name=first["name"],
        )
        go("turn_assigned", seat_id=nxt["id"], seat_name=nxt["name"])
        go("thinking", seat_id=nxt["id"], seat_name=nxt["name"])
        go(
            "speaking",
            seat_id=nxt["id"],
            seat_name=nxt["name"],
            sample_text="Motion preview. No provider was called.",
        )
    go("done")
    go("idle")
    return events
