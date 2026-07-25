"""
party.py

Represents one participant (Alice or Bob) in the secure messaging protocol.

Responsibilities of a Party:
  1. Hold a long-term Ed25519 identity keypair (assumed pre-trusted by the peer,
     per the assignment's PKI-free trust assumption).
  2. Generate a fresh ephemeral X25519 keypair for each session (forward secrecy).
  3. Sign its ephemeral public key with its long-term key, and verify the peer's
     signed ephemeral key before trusting it (this is what defeats MITM).
  4. Derive two directional AES-256-GCM session keys via HKDF-SHA256.
  5. Encrypt/decrypt messages with AES-GCM, using sender name + sequence number
     as Additional Authenticated Data (AAD), and enforce replay protection.

No cryptographic primitive is implemented from scratch -- everything below is a
thin wrapper around the `cryptography` library's audited implementations.
"""

import os
import json
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class Party:
    def __init__(self, name: str):
        self.name = name

        # ---- Long-term identity keypair (Ed25519) ----
        # In a real system this would be generated once and persisted.
        # The assignment lets us assume the peer already has our public key
        # via a trusted out-of-band channel, so we never need a CA/PKI here.
        self.id_priv = Ed25519PrivateKey.generate()
        self.id_pub = self.id_priv.public_key()

        # Populated by trust_peer_identity()
        self.peer_name = None
        self.peer_id_pub = None

        # Ephemeral DH state -- regenerated every session, discarded after use
        self.eph_priv = None
        self.eph_pub = None

        # Session keys -- populated after a successful handshake
        self.send_key = None
        self.recv_key = None

        # Replay / ordering state
        self.send_counter = 0
        self.seen_counters = set()

    # ------------------------------------------------------------------
    # Trust setup (simulates "Alice already knows Bob's public signing key")
    # ------------------------------------------------------------------
    def trust_peer_identity(self, peer_name: str, peer_id_pub):
        self.peer_name = peer_name
        self.peer_id_pub = peer_id_pub

    # ------------------------------------------------------------------
    # Step: ephemeral key generation
    # ------------------------------------------------------------------
    def generate_ephemeral(self):
        self.eph_priv = X25519PrivateKey.generate()
        self.eph_pub = self.eph_priv.public_key()

    def _eph_pub_bytes(self) -> bytes:
        return self.eph_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    # ------------------------------------------------------------------
    # Step: produce the signed handshake message to send to the peer
    # ------------------------------------------------------------------
    def signed_handshake_message(self):
        """Returns (name, ephemeral_pub_bytes, signature)."""
        pub_bytes = self._eph_pub_bytes()
        payload = self.name.encode() + pub_bytes
        signature = self.id_priv.sign(payload)
        return self.name, pub_bytes, signature

    # ------------------------------------------------------------------
    # Step: verify peer's signed ephemeral key, compute DH, derive session keys
    # ------------------------------------------------------------------
    def complete_handshake(self, peer_name: str, peer_eph_pub_bytes: bytes, signature: bytes):
        payload = peer_name.encode() + peer_eph_pub_bytes
        try:
            self.peer_id_pub.verify(signature, payload)
        except Exception as exc:
            raise ValueError(
                f"[{self.name}] Signature verification FAILED for {peer_name}'s "
                f"ephemeral key -- possible MITM attack. Handshake aborted."
            ) from exc

        peer_eph_pub = X25519PublicKey.from_public_bytes(peer_eph_pub_bytes)
        shared_secret = self.eph_priv.exchange(peer_eph_pub)

        # Discard ephemeral private key material immediately -> forward secrecy:
        # even if the long-term signing key leaks later, this session's key
        # cannot be recomputed because eph_priv no longer exists.
        self.eph_priv = None

        # ---- HKDF-SHA256: derive 64 bytes -> two 32-byte AES-256 keys ----
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=None,
            info=b"secure-messaging-session-v1",
        )
        okm = hkdf.derive(shared_secret)
        key1, key2 = okm[:32], okm[32:]

        # Deterministic, symmetric assignment of directional keys: whichever
        # name sorts first "owns" key1 as its send key. Both parties compute
        # the same shared_secret, so both reach the same conclusion here.
        if self.name < peer_name:
            self.send_key, self.recv_key = key1, key2
        else:
            self.send_key, self.recv_key = key2, key1

    # ------------------------------------------------------------------
    # Step: encrypt a message for sending
    # ------------------------------------------------------------------
    def encrypt_message(self, plaintext: bytes) -> dict:
        nonce = os.urandom(12)  # 96-bit nonce, required unique per message under this key
        header = {"sender": self.name, "seq": self.send_counter}
        aad = json.dumps(header, sort_keys=True).encode()

        aesgcm = AESGCM(self.send_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

        packet = {
            "sender": self.name,
            "seq": self.send_counter,
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
        }
        self.send_counter += 1
        return packet

    # ------------------------------------------------------------------
    # Step: decrypt a received packet, with replay protection
    # ------------------------------------------------------------------
    def decrypt_message(self, packet: dict) -> bytes:
        seq = packet["seq"]
        header = {"sender": packet["sender"], "seq": seq}
        aad = json.dumps(header, sort_keys=True).encode()
        nonce = base64.b64decode(packet["nonce"])
        ciphertext = base64.b64decode(packet["ciphertext"])

        # Replay check happens regardless of authenticity so a resent valid
        # packet is rejected even though it would otherwise decrypt fine.
        if seq in self.seen_counters:
            raise ValueError(
                f"[{self.name}] REPLAY DETECTED: sequence number {seq} from "
                f"{packet['sender']} has already been processed. Rejecting."
            )

        aesgcm = AESGCM(self.recv_key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise ValueError(
                f"[{self.name}] AUTHENTICATION FAILED: ciphertext or header "
                f"(AAD) does not match the GCM auth tag. Message rejected."
            ) from exc

        self.seen_counters.add(seq)
        return plaintext