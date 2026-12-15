"""Simulated mission with attacks: python -m secure_telemetry.simulate"""

import argparse
import json
import random
from pathlib import Path

from .frame import HEADER, Kind, Rejected, mission_secret
from .link import Receiver, Sender
from .messages import TELEMETRY, Telemetry
from .monitor import LinkMonitor

ROOT = Path(__file__).resolve().parents[2]
ATTACKS = ("none", "forge", "modify", "replay", "reflect", "jam")


def damage(frame: bytes, error_rate: float, rng: random.Random) -> bytes:
    """Flip bits at random, as a noisy acoustic channel does."""
    data = bytearray(frame)
    for bit in range(8 * len(data)):
        if rng.random() < error_rate:
            data[bit // 8] ^= 1 << bit % 8
    return bytes(data)


def mission(attack: str, seed: int, seconds: int = 900, start: int = 300) -> dict:
    """One telemetry frame per second over a channel with loss and bit errors."""
    if attack not in ATTACKS:
        raise ValueError(f"unknown attack: {attack}")
    rng = random.Random(seed)
    secret = mission_secret(bytes(range(32)), "simulated mission")
    robot = Sender(secret, Kind.TELEMETRY, frames_per_epoch=200)
    surface, monitor = Receiver(secret, Kind.TELEMETRY), LinkMonitor()
    # The operator's own commands travel through the same water
    console = Sender(secret, Kind.COMMAND)
    captured: list[bytes] = []
    alerts, delivered, hostile_accepted, late = [], 0, 0, 0
    received: set[bytes] = set()

    for now in range(seconds):
        state = Telemetry(
            20 + rng.gauss(0, 0.2), rng.gauss(0, 2), rng.gauss(0, 2), 14.5, now % 360, 90
        )
        frame = robot.send(state.pack())
        captured.append(frame)
        arrivals: list[tuple[bytes, bool]] = []
        attacking = attack != "none" and now >= start
        lost = rng.random() < 0.05 or (attacking and attack == "jam")
        if not lost and not (attacking and attack == "modify"):
            arrivals.append((damage(frame, 2e-4, rng), False))
        if attacking and attack == "forge":
            arrivals.append((frame[: HEADER.size] + rng.randbytes(len(frame) - HEADER.size), True))
        elif attacking and attack == "modify" and not lost:
            # changes one bit of the encrypted depth
            changed = bytearray(frame)
            changed[HEADER.size] ^= 0x10
            arrivals.append((bytes(changed), True))
        elif attacking and attack == "replay":
            arrivals.append((rng.choice(captured[-40:-1]), True))
        elif attacking and attack == "reflect":
            arrivals.append((console.send(b"\x01\x00\x00"), True))
        # Forged frames come first: the attacker is faster than the robot
        for data, hostile in sorted(arrivals, key=lambda item: not item[1]):
            try:
                Telemetry.unpack(surface.receive(data))
            except Rejected as error:
                alert = monitor.rejected(error.reason, now)
                if alert:
                    alerts.append(alert)
            else:
                monitor.accepted(now)
                # A captured frame that never arrived is new to the receiver
                late += hostile and data in captured and data not in received
                hostile_accepted += hostile and (data not in captured or data in received)
                delivered += not hostile
                received.add(data)
        alert = monitor.check_silence(now)
        if alert:
            alerts.append(alert)
    during = [a for a in alerts if a.time >= start]
    return {
        "delivered_share": delivered / seconds,
        "hostile_accepted": hostile_accepted,
        "late_frames": late,
        "false_alerts_before_attack": len(alerts) - len(during),
        "first_alert_s": during[0].time - start + 1 if during else None,
        "alert": during[0].kind if during else None,
    }


def overhead() -> dict[str, dict[str, float]]:
    """Security bytes for the 11-byte telemetry payload."""
    out = {}
    for name, tag in (("AES-GCM, 16-byte tag", 16), ("AES-CCM, 8-byte tag", 8)):
        size = HEADER.size + TELEMETRY.size + tag
        # 100 bit/s: a slow, long-range acoustic link
        out[name] = {"frame_bytes": size, "seconds_at_100_bps": size * 8 / 100}
    return out


def main() -> None:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="small run, writes nothing")
    quick = parser.parse_args().quick
    runs = 2 if quick else 50
    results = {"runs": runs, "attacks": {}, "overhead": overhead()}
    for attack in ATTACKS:
        rows = [mission(attack, seed) for seed in range(runs)]
        first = sorted(r["first_alert_s"] for r in rows if r["first_alert_s"] is not None)
        results["attacks"][attack] = {
            "hostile_frames_accepted": sum(r["hostile_accepted"] for r in rows),
            "lost_frames_delivered_late": sum(r["late_frames"] for r in rows),
            "missions_with_alert": len(first),
            "median_first_alert_s": first[len(first) // 2] if first else None,
            "alert": sorted({r["alert"] for r in rows if r["alert"]}),
            "false_alerts_before_attack": sum(r["false_alerts_before_attack"] for r in rows),
            "delivered_percent": round(100 * sum(r["delivered_share"] for r in rows) / runs, 1),
        }
    print(json.dumps(results, indent=2))
    if not quick:
        (ROOT / "results").mkdir(exist_ok=True)
        text = json.dumps(results, indent=2) + "\n"
        (ROOT / "results/results.json").write_text(text, newline="\n")


if __name__ == "__main__":
    main()
