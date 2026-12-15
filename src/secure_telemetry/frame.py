"""Frame format and encryption.

    version and type (1) | epoch (2) | sequence (4) | ciphertext (n) | tag (8 or 16)

Acoustic modems are slow, so every byte counts. The AES-GCM nonce is not sent:
both sides build it from the direction, the epoch and the sequence number. The
key changes with every mission and every epoch, so a nonce never repeats.
"""

import struct
from dataclasses import dataclass
from enum import IntEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

VERSION = 1
HEADER = struct.Struct(">BHI")
MAX_SEQUENCE = 2**32 - 1
MAX_EPOCH = 2**16 - 1


class Kind(IntEnum):
    """Direction and purpose. Each kind has its own key."""

    TELEMETRY = 1  # robot to surface
    COMMAND = 2  # surface to robot


class Rejected(ValueError):
    """The frame must be ignored. `reason` is a short machine-readable code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Header:
    """Decoded header. It is authenticated but not encrypted."""

    kind: Kind
    epoch: int
    sequence: int

    def pack(self) -> bytes:
        """Encode the header."""
        return HEADER.pack(VERSION << 4 | self.kind, self.epoch, self.sequence)

    @classmethod
    def unpack(cls, frame: bytes) -> "Header":
        """Decode the header of an untrusted frame."""
        if len(frame) < HEADER.size:
            raise Rejected("malformed")
        first, epoch, sequence = HEADER.unpack_from(frame)
        if first >> 4 != VERSION or first & 0x0F not in (1, 2):
            raise Rejected("malformed")
        return cls(Kind(first & 0x0F), epoch, sequence)


def mission_secret(master: bytes, mission_id: str) -> bytes:
    """Secret for one mission. The robot gets only this one, never the master key."""
    if len(master) < 32:
        raise ValueError("the master key needs at least 32 bytes")
    return HKDF(SHA256(), 32, salt=None, info=b"mission|" + mission_id.encode()).derive(master)


def next_secret(secret: bytes) -> bytes:
    """One-way step to the next epoch. Old secrets cannot be computed from new ones."""
    return HKDFExpand(SHA256(), 32, info=b"next epoch").derive(secret)


class FrameCipher:
    """Encrypts and decrypts the frames of one kind in one epoch.

    Telemetry uses AES-GCM with a 16-byte tag. AES-CCM with an 8-byte tag is
    available for very slow links. GCM is not used with short tags, because its
    security drops faster than the tag length suggests.
    """

    def __init__(self, secret: bytes, kind: Kind, *, short_tag: bool = False):
        info = b"frame key|" + bytes([kind, short_tag])
        key = HKDFExpand(SHA256(), 16, info=info).derive(secret)
        self.tag_bytes = 8 if short_tag else 16
        self._cipher = AESCCM(key, tag_length=8) if short_tag else AESGCM(key)

    @staticmethod
    def _nonce(header: Header) -> bytes:
        return header.pack().rjust(12, b"\0")

    def seal(self, header: Header, payload: bytes) -> bytes:
        """Build a complete frame."""
        packed = header.pack()
        return packed + self._cipher.encrypt(self._nonce(header), payload, packed)

    def open(self, header: Header, frame: bytes) -> bytes:
        """Verify and decrypt."""
        if len(frame) < HEADER.size + self.tag_bytes:
            raise Rejected("malformed")
        try:
            return self._cipher.decrypt(
                self._nonce(header), frame[HEADER.size :], frame[: HEADER.size]
            )
        except InvalidTag as error:
            raise Rejected("authentication") from error
