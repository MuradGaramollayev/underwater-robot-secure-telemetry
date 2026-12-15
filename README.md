# underwater-robot-secure-telemetry

Encrypted and replay-protected telemetry and command link for an underwater robot, tested against a simulated attacker.

[![CI](https://github.com/MuradGaramollayev/underwater-robot-secure-telemetry/actions/workflows/ci.yml/badge.svg)](https://github.com/MuradGaramollayev/underwater-robot-secure-telemetry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> Personal project inspired by my team work on ORKA. Not ORKA code.

Radio does not work well under water, so robots use acoustic modems. These are slow, lose frames and can be heard by anyone nearby. Full TLS sessions do not fit such a link. This project uses small, self-contained frames instead.

## Design

```mermaid
flowchart LR
    MK[Master key<br/>stays on shore] -->|HKDF, mission ID| MS[Mission secret]
    MS -->|one-way step| E1[Epoch 1, 2, 3 ...]
    MS --> TK[Telemetry key]
    MS --> CK[Command key]
    TK --> R[Robot] -- telemetry --> S[Surface]
    CK --> S -- commands --> R
    S --> M[Link monitor]
    M --> A[Alert]
```

```
version, kind | epoch | sequence | ciphertext | tag
1 byte        | 2     | 4        | n          | 16 (or 8)
```

| Threat | Protection |
|---|---|
| Forged or modified frames | AES-GCM with a 16-byte tag. The header is authenticated as well |
| Replayed frames | Sequence window of 64 for telemetry. Commands must be strictly newer than the last one |
| Held-back commands | Rejected, because a newer command has already arrived |
| Own frames sent back | Separate keys for each direction |
| Stolen robot | It holds the secret of one mission only. Old epochs cannot be computed from the current one |
| Jamming | Cannot be prevented. An alert is raised after 30 seconds of silence |

The nonce is not transmitted, which saves 12 bytes per frame. Both sides derive it from kind, epoch and sequence number.

## Results

50 simulated missions of 15 minutes per case, with 5 % lost frames and random bit errors. The attack starts after five minutes. From `python -m secure_telemetry.simulate` ([results/results.json](results/results.json)):

| Attack | Hostile frames accepted | Missions with alert | Median time to alert |
|---|---|---|---|
| Forged frames | 0 | 50 of 50 | 8 s |
| Modified frames | 0 | 50 of 50 | 8 s |
| Replay | 0 duplicates | 50 of 50 | 3 s |
| Reflected frames | 0 | 50 of 50 | 10 s |
| Jamming | 0 | 50 of 50 | 30 s |
| No attack | 0 | 1 of 50 (false alarm) | |

**What replay can still do:** if a telemetry frame was lost or damaged and the attacker sends the recorded copy a little later, it is accepted once, because the receiver has never seen it. This happened 1749 times in 50 missions. The content is genuine but up to 40 seconds old. For commands this would be dangerous, so the command channel does not accept older frames at all.

| Mode, 11-byte telemetry | Frame size | Time at 100 bit/s |
|---|---|---|
| AES-GCM, 16-byte tag | 34 bytes | 2.7 s |
| AES-CCM, 8-byte tag | 26 bytes | 2.1 s |

## Quick start

```bash
pip install -e ".[dev]"
python -m secure_telemetry.simulate
pytest
```

```python
from secure_telemetry.frame import Kind, mission_secret
from secure_telemetry.link import Receiver, Sender

secret = mission_secret(master_key, "2026-12-15 dive 1")
frame = Sender(secret, Kind.COMMAND).send(b"surface")
Receiver(secret, Kind.COMMAND).receive(frame)
```

## Limitations

- **A mission ID must never be used twice, and a sender must not restart within a mission.** Both would repeat a nonce, which breaks AES-GCM. A real system has to store the counter in permanent memory.
- The channel is a simple model with random loss and bit errors. No modem or water was involved.
- Frames of an old epoch are dropped after a key change, even if they are only late.
- There is no error correction. Real acoustic links need it.
- Traffic patterns are visible: an eavesdropper sees when and how much is sent.
- The code has not had an independent security review.

## Project status and history

Written in December 2026 as a personal project. It contains no code or data from ORKA or from any employer. An AI coding assistant was used, as the commit trailers show.

## License

[MIT](LICENSE)
