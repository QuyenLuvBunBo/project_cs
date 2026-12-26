"""
Reproducible security probes (E02-E07) for src/messenger.py.
Run from project root: python run_experiments.py
(For E01, run tests/test_messenger.py; see README/slides note on Windows SIGALRM.)
"""
import copy
import os
import pickle
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "src")))

from messenger import MAX_SKIP, MAX_SKIPPED_KEYS, MessengerClient
from lib import (
    compute_dh,
    decrypt_with_gcm,
    generate_ecdsa,
    generate_eg,
    gov_encryption_data_str,
    hmac_to_aes_key,
    sign_with_ecdsa,
)


def gov_decrypt(gov_priv, packet):
    header, ciphertext = packet
    dh = compute_dh(gov_priv, header["v_gov"])
    gov_key = hmac_to_aes_key(dh, gov_encryption_data_str)
    mk = decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
    return decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))


def setup_pair():
    ca = generate_ecdsa()
    gov = generate_eg()
    alice = MessengerClient(ca["public"], gov["public"])
    bob = MessengerClient(ca["public"], gov["public"])
    alice_cert = alice.generate_certificate("alice")
    bob_cert = bob.generate_certificate("bob")
    alice.receive_certificate(bob_cert, sign_with_ecdsa(ca["private"], str(bob_cert)))
    bob.receive_certificate(alice_cert, sign_with_ecdsa(ca["private"], str(alice_cert)))
    return alice, bob, gov


def main():
    # E02: Government key escrow decryption (and rejection with wrong key)
    alice, bob, gov = setup_pair()
    wrong_gov = generate_eg()
    pkt = alice.send_message("bob", "Secret locker code: 4071")
    gov_pt = gov_decrypt(gov["private"], pkt)
    bob_pt = bob.receive_message("alice", pkt)
    wrong_err = None
    try:
        gov_decrypt(wrong_gov["private"], pkt)
    except Exception as exc:
        wrong_err = f"{type(exc).__name__}: {exc}"
    print(f"E02 GOV_DECRYPT: gov==bob is {gov_pt == bob_pt} ('{gov_pt}')")
    print(f"E02 WRONG_GOV:   REJECTED -> {wrong_err}")

    # E03: Header tampering rejected + atomic state rollback
    alice, bob, _ = setup_pair()
    bob.receive_message("alice", alice.send_message("bob", "handshake"))
    genuine = alice.send_message("bob", "Transfer $100")
    forged_hdr = copy.deepcopy(genuine[0])
    forged_hdr["v_gov"] = generate_eg()["public"]
    tamper_err = None
    try:
        bob.receive_message("alice", (forged_hdr, genuine[1]))
    except Exception as exc:
        tamper_err = f"{type(exc).__name__}: {exc}"
    recovered = bob.receive_message("alice", genuine)
    print(f"E03 TAMPER:      REJECTED -> {tamper_err}")
    print(f"E03 ROLLBACK:    genuine decrypted -> '{recovered}'")

    # E04: Replay attack detection
    replay_err = None
    try:
        bob.receive_message("alice", genuine)
    except Exception as exc:
        replay_err = f"{type(exc).__name__}: {exc}"
    print(f"E04 REPLAY:      REJECTED -> {replay_err}")

    # E05: Out-of-order delivery across a DH ratchet step
    alice, bob, _ = setup_pair()
    m1 = alice.send_message("bob", "msg-1 (delayed)")
    m2 = alice.send_message("bob", "msg-2 (delayed)")
    m3 = alice.send_message("bob", "msg-3")
    r3 = bob.receive_message("alice", m3)
    cached_after_m3 = len(bob.conns["alice"]["MKSKIPPED"])
    reply = bob.send_message("alice", "ack")
    alice.receive_message("bob", reply)
    m4 = alice.send_message("bob", "msg-4 (after DH ratchet)")
    r4 = bob.receive_message("alice", m4)
    r2 = bob.receive_message("alice", m2)
    r1 = bob.receive_message("alice", m1)
    cached_after_drain = len(bob.conns["alice"]["MKSKIPPED"])
    print(
        f"E05 OOO:         m3='{r3}', m4='{r4}', m2='{r2}', m1='{r1}' "
        f"| MKSKIPPED: {cached_after_m3} -> {cached_after_drain}"
    )

    # E06: Bounded per-contact storage (MAX_SKIP DoS guard + constant size)
    alice, bob, _ = setup_pair()
    base = alice.send_message("bob", "init")
    bob.receive_message("alice", base)
    huge_hdr = copy.deepcopy(base[0])
    huge_hdr["n"] = MAX_SKIP + 500
    skip_err = None
    try:
        bob.receive_message("alice", (huge_hdr, base[1]))
    except Exception as exc:
        skip_err = f"{type(exc).__name__}: {exc}"
    sizes = []
    for i in range(100):
        bob.receive_message("alice", alice.send_message("bob", f"a-{i}"))
        alice.receive_message("bob", bob.send_message("alice", f"b-{i}"))
        if i in (5, 50, 99):
            sizes.append(len(pickle.dumps(alice.conns["bob"])))
    print(f"E06 SKIP_GUARD:  REJECTED -> {skip_err}")
    print(
        f"E06 STATE_SIZE:  MAX_SKIP={MAX_SKIP}, MAX_SKIPPED_KEYS={MAX_SKIPPED_KEYS}, "
        f"bytes@round[5,50,99]={sizes}"
    )

    # E07: DH keys not yet changed -> stolen private keys recover an old message
    alice, bob, _ = setup_pair()
    old = alice.send_message("bob", "code 4071")
    bob.receive_message("alice", old)
    peer = alice.certs["bob"]["public_key"]
    sk = compute_dh(alice.eg_key_pair["private"], peer)
    _, ck = alice._kdf_rk(sk, compute_dh(alice.conns["bob"]["DHs"]["private"], peer))
    _, mk = alice._kdf_ck(ck)
    past = decrypt_with_gcm(mk, old[1], old[0]["receiver_iv"], str(old[0]))
    print(f"E07 STATIC_DH:   old message recovered -> '{past}'")


if __name__ == "__main__":
    main()