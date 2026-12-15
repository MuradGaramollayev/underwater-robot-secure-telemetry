# Walkthrough

Plain-English notes for explaining this project in an interview.

## One-minute version

An underwater robot talks over a slow acoustic link that anyone can listen to. I designed small frames that are encrypted, signed and numbered. The receiver drops everything that is forged, changed or repeated, and a monitor tells the operator what kind of attack is happening.

## Follow the code

1. `frame.py`: the frame layout, key derivation and encryption.
2. `link.py`: `Sender` counts frames and changes keys. `Receiver` checks frames in a fixed order.
3. `monitor.py`: counts rejected frames in a one-minute window.
4. `simulate.py`: the noisy channel and the attacker.

## Order of checks in the receiver

1. Is the header well formed and of the right kind?
2. Is the epoch current or slightly ahead?
3. Is the tag valid?
4. Is the sequence number new?
5. Only now does the state change.

The last point matters. If a forged frame could move the window forward, an attacker could lock out the real robot with one packet.

## Questions to expect

**Why not TLS or DTLS?** The handshake needs several large messages. At 100 bit/s that takes minutes, and it fails when frames are lost.

**Why AES-GCM and not Ascon?** The library I use has a well-tested AES-GCM, and many microcontrollers have AES hardware. Ascon is a good option for small chips without it.

**Why does the short tag use CCM?** GCM loses security faster than expected with short tags. CCM does not have this weakness.

**What happens if the robot is captured?** The attacker gets the current epoch secret. Future frames of this mission can be read, past epochs and other missions cannot.

**What is the weakest point?** Nonce reuse after a restart. The counter must survive a power loss.

**How does this relate to ORKA?** It is the same kind of problem. The code is my own and was written separately.
