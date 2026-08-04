# Authenticated Secure Messaging Application Architecture

A proof-of-concept secure messaging protocol between two simulated users,
Alice and Bob, demonstrating authenticated key exchange, encrypted/authenticated messaging, and simulations of different types of attacks over a simulated insecure
channel.

Designed and implemented a secure communication architecture using industry-standard cryptographic techniques. Integrated symmetric and asymmetric encryption, cryptographic hashing, and digital signatures to protect data confidentiality, verify integrity, and authenticate communicating parties.

Throughout the project, evaluated and selected appropriate cryptographic primitives for different security requirements, analyzed secure communication protocols, implemented secure key management practices, and assessed potential vulnerabilities to identify and mitigate common cryptographic weaknesses. This project strengthened my understanding of secure protocol design and the practical application of cryptography in protecting digital communications.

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
4. Sends a normal message that undergoes encryption and then goes through decryption once the receiver gets the message.
5. Runs all 7 required attack tests (Reading messages sent between Alice and Bob, Modification of messages, Deletion of messages, Replay old messages, Injection of old messages, Replace public key-exchange values, Attempt of man-in-the-middle attack), printing ACCEPTED/REJECTED for each.
6. Prints an explanation of a man-in-the-middle attack against
   unauthenticated Diffie-Hellman, and how the signed handshake prevents it.

The terminal will display the output for the secure messaging protocol steps as well as for the different attack test simulations that occur in the simulated insecure communication channel between Alice and Bob.

## Notes on design
- No cryptographic primitive is implemented from scratch; all primitives
  come from the `cryptography` library (Ed25519, X25519, HKDF-SHA256,
  AES-256-GCM)
- The "network" is fully simulated in-process (no real sockets) per the
  assignment's scope -- `network.py` just logs and passes packets between
  function calls, with `Attacker` helper methods to tamper/replay them

