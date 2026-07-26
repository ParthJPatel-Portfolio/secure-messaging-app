# Authenticated Secure Messaging Application

A proof-of-concept secure messaging protocol between two simulated users,
Alice and Bob, demonstrating authenticated key exchange, encrypted/
authenticated messaging, and replay protection over a simulated insecure
channel.

## Requirements

- Python 3.10+
- `cryptography` library

Install the dependency:

```bash
pip install cryptography
```

(If your environment requires it: `pip install cryptography --break-system-packages`)

## Project structure

```
secure_messaging/
  party.py     # Party class: identity keys, handshake, session keys, encrypt/decrypt
  network.py   # Simulated insecure channel + Attacker (tamper/replay helpers)
  demo.py      # Runs the full protocol + all required attack demonstrations
  README.md
```

## How to run

To run the secure messaging protocol simulation, execute the following in a Python terminal (VS Code):

```bash
python demo.py
```

This single script:
1. Generates long-term Ed25519 identity keys for Alice and Bob.
2. Generates ephemeral X25519 keys and performs a signed handshake.
3. Verifies signatures, computes the shared DH secret, and derives two
   directional AES-256-GCM session keys via HKDF-SHA256.
4. Sends a normal message to confirm the baseline works.
5. Runs all 7 required attack tests (Reading messages sent between Alice and Bob, Modification of messages, Deletion of messages, Replay old messages, Injection of old messages, Replace public key-exchange values, Attempt of man-in-the-middle attack), printing ACCEPTED/REJECTED for each.
6. Prints an explanation of a man-in-the-middle attack against
   unauthenticated Diffie-Hellman, and how the signed handshake prevents it.

Capture the terminal output (or screenshot it) for the "Attack
Demonstrations" section of the report -- the printed output already covers
all four required tests.

## Notes on design

- No cryptographic primitive is implemented from scratch; all primitives
  come from the `cryptography` library (Ed25519, X25519, HKDF-SHA256,
  AES-256-GCM).
- The "network" is fully simulated in-process (no real sockets) per the
  assignment's scope -- `network.py` just logs and passes packets between
  function calls, with `Attacker` helper methods to tamper/replay them.
- Ephemeral private keys are discarded immediately after the shared secret
  is computed (see `Party.complete_handshake`), which is what gives basic
  forward secrecy: compromising a long-term signing key later cannot be
  used to recompute past session keys.
