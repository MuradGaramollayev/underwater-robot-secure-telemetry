"""Compact payloads for telemetry and commands."""

import struct
from dataclasses import astuple, dataclass

TELEMETRY = struct.Struct(">HhhhHB")
COMMAND = struct.Struct(">Bh")
COMMANDS = ("surface", "hold", "set_depth", "set_heading")


@dataclass(frozen=True)
class Telemetry:
    """Vehicle state, 11 bytes when packed."""

    depth_m: float
    roll_deg: float
    pitch_deg: float
    temperature_c: float
    heading_deg: float
    battery_percent: int

    def pack(self) -> bytes:
        """Encode with fixed resolution (0.1 units, depth 0.01 m)."""
        depth, roll, pitch, temperature, heading, battery = astuple(self)
        return TELEMETRY.pack(
            round(depth * 100),
            round(roll * 10),
            round(pitch * 10),
            round(temperature * 10),
            round(heading * 10),
            battery,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "Telemetry":
        """Decode a verified payload."""
        depth, roll, pitch, temperature, heading, battery = TELEMETRY.unpack(data)
        return cls(depth / 100, roll / 10, pitch / 10, temperature / 10, heading / 10, battery)


def pack_command(name: str, value: int = 0) -> bytes:
    """Encode a command."""
    return COMMAND.pack(COMMANDS.index(name), value)


def unpack_command(data: bytes) -> tuple[str, int]:
    """Decode a verified command. The depth limit is checked here as well."""
    code, value = COMMAND.unpack(data)
    if code >= len(COMMANDS):
        raise ValueError("unknown command")
    if COMMANDS[code] == "set_depth" and not 0 <= value <= 100:
        raise ValueError("depth outside 0 to 100 m")
    return COMMANDS[code], value
