"""Sender and receiver with key rotation and a replay window."""

from collections import Counter

from .frame import MAX_EPOCH, MAX_SEQUENCE, FrameCipher, Header, Kind, Rejected, next_secret

#: Telemetry may arrive out of order. Commands must not: an attacker could hold
#: back a command and deliver it later, so only newer frames are accepted.
WINDOW = {Kind.TELEMETRY: 64, Kind.COMMAND: 1}
MAX_EPOCH_SKIP = 8


class ReplayWindow:
    """Accepts each sequence number once and tolerates reordering (as in RFC 4303)."""

    def __init__(self, size: int):
        self._size = size
        self._highest = 0
        self._seen = 0  # bit i is set when `highest - i` was received

    def is_new(self, sequence: int) -> bool:
        """Check without changing the state."""
        if sequence == 0:
            return False
        offset = self._highest - sequence
        return offset < 0 or (offset < self._size and not self._seen >> offset & 1)

    def mark(self, sequence: int) -> None:
        """Remember an authenticated sequence number."""
        shift = sequence - self._highest
        if shift > 0:
            self._seen = (self._seen << shift | 1) & ((1 << self._size) - 1)
            self._highest = sequence
        else:
            self._seen |= 1 << -shift


class Sender:
    """One direction of the link."""

    def __init__(
        self, secret: bytes, kind: Kind, *, frames_per_epoch: int = 1000, short_tag: bool = False
    ):
        if not 0 < frames_per_epoch <= MAX_SEQUENCE:
            raise ValueError("frames_per_epoch is out of range")
        self._secret, self._kind, self._short = secret, kind, short_tag
        self._limit = frames_per_epoch
        self._epoch = self._sequence = 0
        self._cipher = FrameCipher(secret, kind, short_tag=short_tag)

    def send(self, payload: bytes) -> bytes:
        """Encrypt one payload. Moves to a new key when the epoch is used up."""
        if self._sequence == self._limit:
            self.rotate()
        self._sequence += 1
        return self._cipher.seal(Header(self._kind, self._epoch, self._sequence), payload)

    def rotate(self) -> None:
        """Switch to the next epoch key."""
        if self._epoch == MAX_EPOCH:
            raise RuntimeError("no epochs left, start a new mission")
        self._secret = next_secret(self._secret)
        self._epoch, self._sequence = self._epoch + 1, 0
        self._cipher = FrameCipher(self._secret, self._kind, short_tag=self._short)


class Receiver:
    """Verifies frames. State changes only after successful authentication."""

    def __init__(self, secret: bytes, kind: Kind, *, short_tag: bool = False):
        self._secret, self._kind, self._short = secret, kind, short_tag
        self._epoch = 0
        self._cipher = FrameCipher(secret, kind, short_tag=short_tag)
        self._window = ReplayWindow(WINDOW[kind])
        self.counts: Counter[str] = Counter()

    def receive(self, frame: bytes) -> bytes:
        """Return the payload or raise `Rejected`."""
        try:
            payload = self._receive(frame)
        except Rejected as error:
            self.counts[error.reason] += 1
            raise
        self.counts["accepted"] += 1
        return payload

    def _receive(self, frame: bytes) -> bytes:
        header = Header.unpack(frame)
        if header.kind is not self._kind:
            raise Rejected("wrong kind")
        ahead = header.epoch - self._epoch
        if ahead < 0:
            raise Rejected("old epoch")
        if ahead > MAX_EPOCH_SKIP:
            raise Rejected("epoch too far ahead")
        if ahead == 0:
            # The tag comes first. A damaged sequence number is not a replay.
            payload = self._cipher.open(header, frame)
            if not self._window.is_new(header.sequence):
                raise Rejected("replay")
        else:
            secret = self._secret
            for _ in range(ahead):
                secret = next_secret(secret)
            cipher = FrameCipher(secret, self._kind, short_tag=self._short)
            payload = cipher.open(header, frame)
            self._secret, self._cipher, self._epoch = secret, cipher, header.epoch
            self._window = ReplayWindow(WINDOW[self._kind])
        self._window.mark(header.sequence)
        return payload
