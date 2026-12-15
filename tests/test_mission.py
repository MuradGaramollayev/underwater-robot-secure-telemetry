import pytest

from secure_telemetry.messages import Telemetry, pack_command, unpack_command
from secure_telemetry.monitor import LinkMonitor
from secure_telemetry.simulate import mission


def test_telemetry_round_trip():
    state = Telemetry(12.34, -1.5, 2.0, 14.5, 359.9, 80)
    assert Telemetry.unpack(state.pack()) == state
    assert len(state.pack()) == 11


def test_commands():
    assert unpack_command(pack_command("set_depth", 30)) == ("set_depth", 30)
    with pytest.raises(ValueError, match="depth"):
        unpack_command(pack_command("set_depth", 500))
    with pytest.raises(ValueError, match="unknown"):
        unpack_command(b"\x09\x00\x00")


def test_monitor_ignores_single_errors_and_limits_alerts():
    monitor = LinkMonitor()
    assert monitor.rejected("replay", 0) is None
    assert monitor.rejected("replay", 100) is None
    results = [monitor.rejected("replay", 101 + i) for i in range(20)]
    assert sum(alert is not None for alert in results) == 1


@pytest.mark.parametrize(
    ("attack", "expected"),
    [
        ("forge", "authentication"),
        ("modify", "authentication"),
        ("replay", "replay"),
        ("reflect", "wrong kind"),
        ("jam", "silence"),
    ],
)
def test_attacks_are_blocked_and_reported(attack, expected):
    result = mission(attack, seed=0)
    assert result["hostile_accepted"] == 0
    assert result["alert"] == expected


def test_normal_mission_is_quiet():
    result = mission("none", seed=0)
    assert result["alert"] is None
    assert result["false_alerts_before_attack"] == 0
    assert result["delivered_share"] > 0.85
