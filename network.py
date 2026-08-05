"""
network.py

Simulates the insecure communication channel between Alice and Bob, and an
on-path Attacker who fully controls that channel, per the assignment's
Threat Model:

    The attacker can:
      1. Read all messages sent between Alice and Bob
      2. Modify messages
      3. Delete messages
      4. Replay old messages
      5. Inject fake messages
      6. Replace public key-exchange values
      7. Attempt a man-in-the-middle attack

No real sockets are used -- packets are just Python dicts passed between
function calls, which keeps the focus entirely on the cryptography. Each
capability above has a corresponding method on Attacker (or, for #6/#7,
uses Party's own handshake methods to simulate the substitution, since a
key-exchange value isn't a "packet" like a message is).
"""

import os
import base64
import copy


class Network:
    """A pass-through channel. Every packet that crosses it is logged, which
    is what lets an Attacker later grab a copy for a replay attack, and also
    is what makes capability #1 (read everything) trivially true -- nothing
    on this channel is hidden from an attacker who controls it."""

    def __init__(self):
        self.log = []

    def send(self, packet: dict) -> dict:
        self.log.append(copy.deepcopy(packet))
        return packet


class Attacker:
    """Static helpers representing each capability granted to the attacker
    by the assignment's threat model."""

    # ------------------------------------------------------------------
    # Capability 1: Read all messages sent between Alice and Bob
    # ------------------------------------------------------------------
    @staticmethod
    def eavesdrop(packet: dict) -> dict:
        """The attacker controls the channel, so every field of every packet
        is visible to them -- sender, sequence number, nonce, and ciphertext.
        This method just makes that visibility explicit. Note what it does
        NOT give the attacker: the plaintext. AES-GCM ciphertext reveals no
        information about the message content, which is what satisfies the
        Confidentiality objective despite the attacker being able to "read"
        everything on the wire."""
        return {
            "sender": packet["sender"],
            "seq": packet["seq"],
            "nonce_b64": packet["nonce"],
            "ciphertext_b64": packet["ciphertext"],
        }

    # ------------------------------------------------------------------
    # Capability 2: Modify messages
    # ------------------------------------------------------------------
    @staticmethod
    def flip_ciphertext_byte(packet: dict) -> dict:
        """Flips one bit in the ciphertext -- active tampering with the
        encrypted payload itself."""
        tampered = copy.deepcopy(packet)
        raw = bytearray(base64.b64decode(tampered["ciphertext"]))
        raw[0] ^= 0xFF
        tampered["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        return tampered

    @staticmethod
    def tamper_header(packet: dict, new_seq: int) -> dict:
        """Changes the unencrypted-but-authenticated (AAD) sequence number
        field without touching the ciphertext -- a different flavor of
        message modification, targeting metadata instead of content."""
        tampered = copy.deepcopy(packet)
        tampered["seq"] = new_seq
        return tampered

    # ------------------------------------------------------------------
    # Capability 3: Delete messages
    # ------------------------------------------------------------------
    @staticmethod
    def drop(packet: dict):
        """Simulates the attacker deleting a message in transit -- it simply
        never arrives. Returns None to represent "nothing was delivered."
        Note: our protocol does not (and per the assignment does not need
        to) guarantee delivery/availability -- only that whatever IS
        delivered is authentic. A missing message is detectable only
        indirectly, e.g. a gap in sequence numbers on the next message that
        does arrive."""
        return None

    # ------------------------------------------------------------------
    # Capability 4: Replay old messages
    # ------------------------------------------------------------------
    @staticmethod
    def replay(packet: dict) -> dict:
        """Re-sends a previously captured, fully valid packet verbatim."""
        return copy.deepcopy(packet)

    # ------------------------------------------------------------------
    # Capability 5: Inject fake messages
    # ------------------------------------------------------------------
    @staticmethod
    def inject_fake_message(sender_name: str, seq: int) -> dict:
        """The attacker crafts an entirely new packet from scratch and
        injects it onto the channel, claiming to be `sender_name`. Since the
        attacker does not know the real AES-GCM session key, they cannot
        produce a valid ciphertext/auth tag -- they can only guess random
        bytes. This demonstrates that message ORIGIN, not just message
        integrity, is enforced: the receiver has no way to decrypt this
        without the real key, so a forged packet is rejected even though it
        is well-formed."""
        fake_nonce = os.urandom(12)
        fake_ciphertext = os.urandom(32)  # attacker has no key -> just noise
        return {
            "sender": sender_name,
            "seq": seq,
            "nonce": base64.b64encode(fake_nonce).decode(),
            "ciphertext": base64.b64encode(fake_ciphertext).decode(),
        }

    # ------------------------------------------------------------------
    # Capability 6: Replace public key-exchange values
    # (used together with Capability 7: MITM attempt -- see demo.py)
    # ------------------------------------------------------------------
    @staticmethod
    def substitute_ephemeral_key(claimed_name: str, real_signature_owner_priv=None):
        """Simulates the attacker generating their OWN ephemeral X25519
        keypair and substituting it in place of a legitimate party's
        ephemeral public key during the handshake -- i.e., "replacing the
        public key-exchange value."

        Returns (claimed_name, attacker_pub_bytes, signature_or_None):
          - If real_signature_owner_priv is None, the attacker has no
            long-term private key to forge a valid signature with, so the
            returned signature is None / garbage -- this is the realistic
            case, and is what a receiver's verification step will catch.
          - This method exists separately from Party so the attacker's
            ephemeral key is never mixed into a legitimate Party's state.
        """
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization

        # Generate a new ephemeral (temporary) X25519 private key for the attacker
        attacker_eph_priv = X25519PrivateKey.generate()
        
        # Derive the corresponding public key from the private key
        # The public key can be shared openly; private key must stay secret 
        attacker_eph_pub = attacker_eph_priv.public_key()
        pub_bytes = attacker_eph_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        if real_signature_owner_priv is not None:
            # Only possible if the attacker somehow stole a long-term key --
            # not assumed here, but left as a hook for extending the demo.
            payload = claimed_name.encode() + pub_bytes
            signature = real_signature_owner_priv.sign(payload)
        else:
            # Realistic case: attacker has no long-term private key, so they
            # cannot produce anything that will pass verification. We return
            # random bytes standing in for "attacker's best forgery attempt."
            signature = os.urandom(64)

        return claimed_name, pub_bytes, signature, attacker_eph_priv