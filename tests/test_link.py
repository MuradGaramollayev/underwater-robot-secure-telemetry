import random

import pytest

from secure_telemetry.frame import HEADER, Kind, Rejected, mission_secret, next_secret
from secure_telemetry.link import Receiver, ReplayWindow, Sender

SECRET = mission_secret(bytes(32), "test")


def link(**options):
    short = {"short_tag": options.get("short_tag", False)}
    return Sender(SECRET, Kind.TELEMETRY, **options), Receiver(SECRET, Kind.TELEMETRY, **short)


def reason(receiver, frame):
    with pytest.raises(Rejected) as error:
        receiver.receive(frame)
    return error.value.reason


@pytest.mark.parametrize("short", [False, True])
def test_round_trip(short):
    sender, receiver = link(short_tag=short)
    frame = sender.send(b"depth")
    assert b"depth" not in frame
    assert len(frame) == HEADER.size + 5 + (8 if short else 16)
    assert receiver.receive(frame) == b"depth"


@pytest.mark.parametrize("short", [False, True])
def test_every_flipped_bit_is_rejected(short):
    sender, receiver = link(short_tag=short)
    frame = sender.send(b"depth")
    for bit in range(8 * len(frame)):
        changed = bytearray(frame)
        changed[bit // 8] ^= 1 << bit % 8
        with pytest.raises(Rejected):
            receiver.receive(bytes(changed))
    assert receiver.receive(frame) == b"depth"


def test_replay_and_reordering():
    sender, receiver = link()
    frames = [sender.send(bytes([i])) for i in range(70)]
    assert receiver.receive(frames[3]) == b"\x03"
    assert receiver.receive(frames[1]) == b"\x01"
    assert reason(receiver, frames[1]) == "replay"
    receiver.receive(frames[69])
    assert reason(receiver, frames[2]) == "replay"  # older than the window
    assert receiver.receive(frames[60]) == bytes([60])


def test_a_held_back_command_is_rejected():
    sender, receiver = Sender(SECRET, Kind.COMMAND), Receiver(SECRET, Kind.COMMAND)
    held_back, newer = sender.send(b"dive"), sender.send(b"surface")
    assert receiver.receive(newer) == b"surface"
    assert reason(receiver, held_back) == "replay"


def test_window_matches_a_simple_model():
    rng, window, seen, highest = random.Random(0), ReplayWindow(64), set(), 0
    for _ in range(5000):
        sequence = max(0, highest + rng.randint(-80, 5))
        expected = sequence > 0 and sequence not in seen and sequence > highest - 64
        assert window.is_new(sequence) == expected
        if expected:
            window.mark(sequence)
            seen.add(sequence)
            highest = max(highest, sequence)


def test_key_rotation_and_lost_frames():
    sender, receiver = link(frames_per_epoch=3)
    frames = [sender.send(bytes([i])) for i in range(12)]
    assert [f[2] for f in frames] == [0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3]
    receiver.receive(frames[0])
    assert receiver.receive(frames[10]) == b"\x0a"  # epochs 1 and 2 were lost
    assert reason(receiver, frames[4]) == "old epoch"


def test_forged_epoch_does_not_change_the_state():
    sender, receiver = link(frames_per_epoch=2)
    forged = bytearray(sender.send(b"a"))
    forged[2] = 5
    assert reason(receiver, bytes(forged)) == "authentication"
    forged[2] = 200
    assert reason(receiver, bytes(forged)) == "epoch too far ahead"
    assert receiver.receive(sender.send(b"b")) == b"b"


def test_keys_are_separated():
    _, receiver = link()
    assert reason(receiver, Sender(SECRET, Kind.COMMAND).send(b"x")) == "wrong kind"
    other = Sender(mission_secret(bytes(32), "other mission"), Kind.TELEMETRY)
    assert reason(receiver, other.send(b"x")) == "authentication"
    assert next_secret(SECRET) != SECRET


def test_changing_the_kind_in_the_header_fails():
    command = bytearray(Sender(SECRET, Kind.COMMAND).send(b"x"))
    command[0] = command[0] & 0xF0 | Kind.TELEMETRY
    assert reason(link()[1], bytes(command)) == "authentication"


def test_random_input_never_crashes():
    rng, (_, receiver) = random.Random(1), link()
    for _ in range(2000):
        with pytest.raises(Rejected):
            receiver.receive(rng.randbytes(rng.randint(0, 60)))


def test_bad_settings():
    with pytest.raises(ValueError, match="32 bytes"):
        mission_secret(b"short", "x")
    with pytest.raises(ValueError, match="out of range"):
        link(frames_per_epoch=0)
