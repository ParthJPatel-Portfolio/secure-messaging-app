"""
demo.py

Runs the full authenticated secure messaging protocol end-to-end, then
demonstrates every capability listed in the assignment's Threat Model:

  1. Read all messages           -> eavesdrop test
  2. Modify messages             -> ciphertext + header tamper tests
  3. Delete messages             -> drop test
  4. Replay old messages         -> replay test
  5. Inject fake messages        -> injection test
  6. Replace key-exchange values -> substitution test
  7. Man-in-the-middle attempt   -> full MITM handshake test

Run with:  python3 demo.py
"""

from party import Party
from network import Network, Attacker


def banner(title: str):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def main():
    # ------------------------------------------------------------------
    # PROTOCOL SETUP
    # ------------------------------------------------------------------
    banner("STEP 1: Long-term identity key generation (Ed25519)")
    alice = Party("alice")
    bob = Party("bob")
    print("Alice and Bob each generated a long-term Ed25519 signing keypair.")

    banner("STEP 2: Pre-shared trust (assignment's PKI-free assumption)")
    alice.trust_peer_identity("bob", bob.id_pub)
    bob.trust_peer_identity("alice", alice.id_pub)
    print("Alice trusts Bob's long-term public key and vice versa (assumed pre-shared).")

    banner("STEP 3: Ephemeral X25519 key-exchange keypair generation")
    alice.generate_ephemeral()
    bob.generate_ephemeral()
    print("Both parties generated fresh, session-only ephemeral DH keypairs.")

    banner("STEP 4: Signed handshake exchange (authenticates the key exchange)")
    a_name, a_pub, a_sig = alice.signed_handshake_message()
    b_name, b_pub, b_sig = bob.signed_handshake_message()
    print("Alice -> Bob : (name='alice', ephemeral_pubkey, signature)")
    print("Bob   -> Alice: (name='bob',   ephemeral_pubkey, signature)")

    banner("STEP 5: Signature verification + DH shared secret + HKDF derivation")
    alice.complete_handshake(b_name, b_pub, b_sig)
    bob.complete_handshake(a_name, a_pub, a_sig)
    assert alice.send_key == bob.recv_key
    assert alice.recv_key == bob.send_key
    print("Signatures verified OK. Shared secret confirmed equal on both sides.")
    print("HKDF-SHA256 derived two directional AES-256-GCM session keys.")

    network = Network()

    banner("STEP 6: Normal message exchange (baseline -- should be ACCEPTED)")
    pkt = alice.encrypt_message(b"Hey Bob, meet me at 8pm.")
    delivered = network.send(pkt)
    plaintext = bob.decrypt_message(delivered)
    print(f"Alice sent (seq={pkt['seq']}): 'Hey Bob, meet me at 8pm.'")
    print(f"Bob decrypted: {plaintext.decode()!r}")
    print("RESULT: ACCEPTED (expected)")

    # ------------------------------------------------------------------
    # THREAT MODEL CAPABILITY 1: Read all messages (eavesdrop)
    # ------------------------------------------------------------------
    banner("ATTACK TEST 1: Eavesdropping (attacker reads everything on the wire)")
    pkt_eave = alice.encrypt_message(b"The launch code is 4471.")
    on_wire = network.send(pkt_eave)
    seen = Attacker.eavesdrop(on_wire)
    print("Attacker captures the packet and can see every field:")
    print(f"  sender:          {seen['sender']}")
    print(f"  seq:             {seen['seq']}")
    print(f"  nonce:     {seen['nonce_b64']}")
    print(f"  ciphertext:{seen['ciphertext_b64']}")
    print("NOTE: the attacker sees metadata and ciphertext, but the plaintext")
    print("'The launch code is 4471.' is nowhere in what they captured --")
    print("Confidentiality holds even though the attacker controls the channel.")
    bob.decrypt_message(on_wire)  # legitimate delivery still proceeds normally

    # ------------------------------------------------------------------
    # THREAT MODEL CAPABILITY 2: Modify messages
    # ------------------------------------------------------------------
    banner("ATTACK TEST 2a: Message modification (flip one ciphertext byte)")
    pkt2 = alice.encrypt_message(b"Send me the account password.")
    on_wire2 = network.send(pkt2)
    tampered = Attacker.flip_ciphertext_byte(on_wire2)
    print(f"Original packet sent by Alice:")
    print(f"  {on_wire2}")
    print(f"Packet after attacker tampering (ciphertext byte flipped):")
    print(f"  {tampered}")
    print(f"Diff -> ciphertext BEFORE: {on_wire2['ciphertext']}")
    print(f"        ciphertext AFTER:  {tampered['ciphertext']}")
    try:
        bob.decrypt_message(tampered)
        print("RESULT: ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"RESULT: REJECTED (expected) -> {e}")

    banner("ATTACK TEST 2b: Header modification (change sequence number field)")
    pkt3 = alice.encrypt_message(b"Transfer $10 to Bob.")
    on_wire3 = network.send(pkt3)
    forged = Attacker.tamper_header(on_wire3, new_seq=9999)
    print(f"Original packet sent by Alice:")
    print(f"  {on_wire3}")
    print(f"Packet after attacker tampering (seq field rewritten):")
    print(f"  {forged}")
    print(f"Diff -> seq BEFORE: {on_wire3['seq']}   seq AFTER: {forged['seq']}")
    print("Note: ciphertext bytes are IDENTICAL in both packets -- only the")
    print("header field changed, yet decryption still fails (see below).")
    try:
        bob.decrypt_message(forged)
        print("RESULT: ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"RESULT: REJECTED (expected) -> {e}")
    print("Because 'seq' is bound in as AAD, altering it invalidates the GCM auth tag.")

    # ------------------------------------------------------------------
    # THREAT MODEL CAPABILITY 3: Delete messages
    # ------------------------------------------------------------------
    banner("ATTACK TEST 3: Message deletion (attacker drops a packet in transit)")
    pkt_drop = alice.encrypt_message(b"Are we still on for tonight?")
    on_wire_drop = network.send(pkt_drop)
    print(f"Alice sends seq={pkt_drop['seq']}.")
    result = Attacker.drop(on_wire_drop)
    print(f"Attacker deletes the packet. Delivered to Bob: {result}")
    print("RESULT: Bob never receives this message -- no crypto check can prevent")
    print("deletion outright.")
    print("A gap between sequence numbers on the NEXT accepted message is the")
    print("only indirect evidence Bob would have that something went missing.")

    # ------------------------------------------------------------------
    # THREAT MODEL CAPABILITY 4: Replay old messages
    # ------------------------------------------------------------------
    banner("ATTACK TEST 4: Replay attack (resend a previously valid message)")
    pkt4 = alice.encrypt_message(b"Confirmed, sending payment now.")
    delivered4 = network.send(pkt4)
    print(f"Packet Alice sends (seq={pkt4['seq']}):")
    print(f"  {delivered4}")
    plaintext4 = bob.decrypt_message(delivered4)
    print(f"First delivery -> ACCEPTED. Bob decrypts plaintext: {plaintext4.decode()!r}")
    replayed = Attacker.replay(delivered4)
    print(f"Attacker captured an EXACT copy of that packet and resends it, byte-for-byte:")
    print(f"  {replayed}")
    print(f"(Identical to original packet: {replayed == delivered4})")
    try:
        bob.decrypt_message(replayed)
        print("RESULT: ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"RESULT: REJECTED (expected) -> {e}")

    # ------------------------------------------------------------------
    # THREAT MODEL CAPABILITY 5: Inject fake messages
    # ------------------------------------------------------------------
    banner("ATTACK TEST 5: Message injection (attacker fabricates a new packet)")
    fake_packet = Attacker.inject_fake_message(sender_name="alice", seq=alice.send_counter)
    print("Attacker crafts a brand-new packet from scratch, claiming to be Alice,")
    print(f"with random nonce/ciphertext bytes (no real session key known): {fake_packet}")
    try:
        bob.decrypt_message(fake_packet)
        print("RESULT: ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"RESULT: REJECTED (expected) -> {e}")
    print("The attacker cannot produce a valid GCM auth tag without the real")
    print("session key, so a fabricated message is indistinguishable from random")
    print("noise to the receiver's decryption step.")

    # ------------------------------------------------------------------
    # THREAT MODEL CAPABILITY 6 + 7: Replace key-exchange values / MITM
    # ------------------------------------------------------------------
    banner("ATTACK TEST 6: Replace public key-exchange value (unsigned substitution)")
    print("Attacker generates their OWN ephemeral X25519 keypair and tries to pass")
    print("it off as Alice's, without possessing Alice's long-term signing key.")
    fake_name, fake_pub, fake_sig, _attacker_priv = Attacker.substitute_ephemeral_key("alice")
    print(f"Forged handshake message sent to Bob: (name='{fake_name}', "
          f"fake_ephemeral_pubkey, forged_signature)")
    try:
        # Bob attempts to complete a NEW handshake using the forged values.
        bob_mitm_test = Party("bob")
        bob_mitm_test.trust_peer_identity("alice", alice.id_pub)
        bob_mitm_test.generate_ephemeral()
        bob_mitm_test.complete_handshake(fake_name, fake_pub, fake_sig)
        print("RESULT: HANDSHAKE ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"RESULT: HANDSHAKE REJECTED (expected) -> {e}")

    banner("ATTACK TEST 7: Full man-in-the-middle attempt (both directions)")
    print("Mallory sits between Alice and Bob and tries to run TWO separate")
    print("handshakes: one impersonating Alice-to-Bob, one impersonating")
    print("Bob-to-Alice, so she can decrypt/re-encrypt everything that passes")
    print("through her in both directions.\n")

    # Mallory forges two SEPARATE handshake messages -- one where she claims
    # to be "alice" (to send toward Bob), and one where she claims to be
    # "bob" (to send toward Alice). Each call generates a real, valid X25519
    # ephemeral keypair, but signs it with garbage bytes instead of a real
    # signature, since Mallory doesn't have Alice's or Bob's private key.
    # The trailing `_` discards the returned attacker private key, which
    # isn't needed for this test.
    mallory_to_bob_name, mallory_to_bob_pub, mallory_to_bob_sig, _ = \
        Attacker.substitute_ephemeral_key("alice")
    mallory_to_alice_name, mallory_to_alice_pub, mallory_to_alice_sig, _ = \
        Attacker.substitute_ephemeral_key("bob")
    
    # Set up a FRESH copy of Bob to receive Mallory's forged "Alice" message.
    # A new Party is used (rather than reusing the real `bob` from earlier
    # in the script) so this test doesn't disturb the legitimate session
    # keys/state that later parts of the script might still rely on.
    bob_side = Party("bob")
    bob_side.trust_peer_identity("alice", alice.id_pub)
    bob_side.generate_ephemeral()

    # Same idea, but a fresh copy of Alice to receive Mallory's forged "Bob"
    # message -- simulating the OTHER half of the two-sided MITM attempt.
    alice_side = Party("alice")
    alice_side.trust_peer_identity("bob", bob.id_pub)
    alice_side.generate_ephemeral()

    # Track whether each side of the attack was actually blocked, so the
    # final summary message only prints if BOTH halves failed as expected.
    mitm_blocked_on_bob_side = False
    mitm_blocked_on_alice_side = False

    # Attempt 1: Mallory, pretending to be Alice, tries to complete a
    # handshake with Bob using her forged (unsigned) ephemeral key.
    # complete_handshake() should reject this at the signature verification
    # step, since Mallory can't produce a signature Bob's stored copy of
    # Alice's real public key will accept.
    try:
        bob_side.complete_handshake(mallory_to_bob_name, mallory_to_bob_pub, mallory_to_bob_sig)
        print("Bob's side: HANDSHAKE ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"Bob's side:   REJECTED (expected) -> {e}")
        mitm_blocked_on_bob_side = True

    # Attempt 2: the mirror image -- Mallory, pretending to be Bob, tries
    # the same thing against Alice's side.
    try:
        alice_side.complete_handshake(mallory_to_alice_name, mallory_to_alice_pub, mallory_to_alice_sig)
        print("Alice's side: HANDSHAKE ACCEPTED  <-- THIS WOULD BE A BUG")
    except ValueError as e:
        print(f"Alice's side: REJECTED (expected) -> {e}")
        mitm_blocked_on_alice_side = True

    # Only declare full success if BOTH halves of the MITM attempt were
    # independently blocked -- a real MITM only needs to succeed on ONE
    # side to compromise the conversation, so both must fail for the
    # protocol to be considered safe here.
    if mitm_blocked_on_bob_side and mitm_blocked_on_alice_side:
        print("\nRESULT: MITM ATTEMPT FULLY BLOCKED on both sides -- Mallory cannot")
        print("forge a valid signature over her substituted ephemeral keys because")
        print("she does not possess Alice's or Bob's long-term private key.")

    # Closing explanation block: not a test, just a printed write-up
    # explaining WHY this attack would have worked without signatures, and
    # WHY signing the ephemeral keys is what specifically prevents it. This
    # satisfies the assignment's requirement for a written MITM explanation,
    # independent of the coded demonstration above.
    banner("MITM EXPLANATION SUMMARY: why unauthenticated DH would have failed here")
    print(
        "If ephemeral X25519 public keys were exchanged WITHOUT signatures (i.e.\n"
        "plain, unauthenticated Diffie-Hellman), the two handshake attempts above\n"
        "would have SUCCEEDED instead of failing:\n"
        "  1. Mallory intercepts Alice's real ephemeral public key and substitutes\n"
        "     her own toward Bob, pretending to be Alice.\n"
        "  2. Mallory intercepts Bob's real ephemeral public key and substitutes a\n"
        "     second key of her own toward Alice, pretending to be Bob.\n"
        "  3. Mallory completes two independent DH exchanges, landing on two\n"
        "     separate shared secrets/session keys -- one shared with Alice,\n"
        "     one shared with Bob.\n"
        "  4. Alice believes she's talking to Bob; Bob believes he's talking to\n"
        "     Alice. In reality both are talking only to Mallory, who decrypts,\n"
        "     reads/edits, and re-encrypts every message in both directions.\n\n"
        "Our protocol closes this by signing every ephemeral public key with the\n"
        "sender's LONG-TERM Ed25519 identity key, which the peer already trusts\n"
        "out-of-band. Mallory cannot forge that signature, so verification fails\n"
        "and the handshake is aborted before any session key is ever derived --\n"
        "exactly what ATTACK TESTS 6 and 7 demonstrated above."
    )

    banner("ALL THREAT MODEL CAPABILITIES DEMONSTRATED SUCCESSFULLY")


if __name__ == "__main__":
    main()