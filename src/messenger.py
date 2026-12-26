###############################################################################
# CS 255
# 1/12/25
#
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str
)

# Domain-separation constants for KDF_RK and KDF_CK
HKDF_INFO_STR = "double-ratchet-rk"
MK_HMAC_CONST = "message-key-const"
CK_HMAC_CONST = "chain-key-const"

# Upper bounds on skipped message keys to keep per-contact memory strictly bounded
MAX_SKIP = 1000
MAX_SKIPPED_KEYS = 2000


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users
        self.eg_key_pair = None
        self.username = None

    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        self.username = username
        self.eg_key_pair = generate_eg()
        certificate = {
            "username": username,
            "public_key": self.eg_key_pair["public"],
        }
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        if (
            not isinstance(certificate, dict)
            or "username" not in certificate
            or "public_key" not in certificate
        ):
            raise ValueError("Tampering detected!")

        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")

        self.certs[certificate["username"]] = certificate

    def _kdf_rk(self, rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
        """Derive a new (root key, chain key) pair from the current root key and DH secret."""
        return hkdf(dh_out, rk, HKDF_INFO_STR)

    def _kdf_ck(self, ck: bytes) -> tuple[bytes, bytes]:
        """Derive a one-time AES message key and the next HMAC chain key."""
        mk = hmac_to_aes_key(ck, MK_HMAC_CONST)
        next_ck = hmac_to_hmac_key(ck, CK_HMAC_CONST)
        return next_ck, mk

    def _init_sender_session(self, name: str) -> dict:
        """Initialize a Double Ratchet session as the first sender (Signal Spec Section 3.3)."""
        if self.eg_key_pair is None:
            raise ValueError("Certificate not generated!")
        if name not in self.certs:
            raise ValueError(f"Unknown recipient: {name}")

        their_pub = self.certs[name]["public_key"]
        sk = compute_dh(self.eg_key_pair["private"], their_pub)
        dhs = generate_eg()
        dh_out = compute_dh(dhs["private"], their_pub)
        rk, cks = self._kdf_rk(sk, dh_out)

        return {
            "DHs": dhs,
            "DHr": their_pub,
            "RK": rk,
            "CKs": cks,
            "CKr": None,
            "Ns": 0,
            "Nr": 0,
            "PN": 0,
            "MKSKIPPED": {},
        }

    def _init_receiver_session(self, name: str) -> dict:
        """Initialize a Double Ratchet session as the first receiver (Signal Spec Section 3.3)."""
        if self.eg_key_pair is None:
            raise ValueError("Certificate not generated!")
        if name not in self.certs:
            raise ValueError(f"Unknown sender: {name}")

        their_pub = self.certs[name]["public_key"]
        sk = compute_dh(self.eg_key_pair["private"], their_pub)

        return {
            "DHs": self.eg_key_pair,
            "DHr": None,
            "RK": sk,
            "CKs": None,
            "CKr": None,
            "Ns": 0,
            "Nr": 0,
            "PN": 0,
            "MKSKIPPED": {},
        }

    def _clone_state(self, state: dict) -> dict:
        """Return a transactional copy of the per-contact session state."""
        return {
            "DHs": state["DHs"],
            "DHr": state["DHr"],
            "RK": state["RK"],
            "CKs": state["CKs"],
            "CKr": state["CKr"],
            "Ns": state["Ns"],
            "Nr": state["Nr"],
            "PN": state["PN"],
            "MKSKIPPED": dict(state["MKSKIPPED"]),
        }

    def _skip_message_keys(self, state: dict, until: int) -> None:
        """Advance receiving chain to index `until`, temporarily caching skipped message keys."""
        if until < state["Nr"]:
            raise ValueError("Message replay or out-of-window message detected!")
        if state["Nr"] + MAX_SKIP < until:
            raise ValueError("Too many skipped messages!")

        if state["CKr"] is not None:
            while state["Nr"] < until:
                next_ckr, mk = self._kdf_ck(state["CKr"])
                state["CKr"] = next_ckr
                if len(state["MKSKIPPED"]) >= MAX_SKIPPED_KEYS:
                    oldest_key = next(iter(state["MKSKIPPED"]))
                    del state["MKSKIPPED"][oldest_key]
                state["MKSKIPPED"][(state["DHr"], state["Nr"])] = mk
                state["Nr"] += 1

    def _dh_ratchet(self, state: dict, their_dh_pub: bytes) -> None:
        """Perform a Diffie-Hellman ratchet step to derive fresh receiving and sending chains."""
        state["PN"] = state["Ns"]
        state["Ns"] = 0
        state["Nr"] = 0
        state["DHr"] = their_dh_pub

        dh_recv = compute_dh(state["DHs"]["private"], state["DHr"])
        state["RK"], state["CKr"] = self._kdf_rk(state["RK"], dh_recv)

        state["DHs"] = generate_eg()
        dh_send = compute_dh(state["DHs"]["private"], state["DHr"])
        state["RK"], state["CKs"] = self._kdf_rk(state["RK"], dh_send)

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.conns:
            self.conns[name] = self._init_sender_session(name)

        state = self.conns[name]

        # Symmetric ratchet step: derive message key and replace old sending chain key
        next_cks, mk = self._kdf_ck(state["CKs"])
        state["CKs"] = next_cks

        # Escrow the message key for the government using a fresh ephemeral ElGamal key pair
        gov_ephem = generate_eg()
        gov_dh = compute_dh(gov_ephem["private"], self.gov_public_key)
        gov_aes_key = hmac_to_aes_key(gov_dh, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)

        # Build message header with ratchet metadata and government access fields
        receiver_iv = gen_random_salt()
        header = {
            "dh": state["DHs"]["public"],
            "pn": state["PN"],
            "n": state["Ns"],
            "receiver_iv": receiver_iv,
            "v_gov": gov_ephem["public"],
            "c_gov": c_gov,
            "iv_gov": iv_gov,
        }
        state["Ns"] += 1

        # Encrypt plaintext with AES-GCM and authenticate the entire header
        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv, str(header))
        return header, ciphertext

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        if not isinstance(message, (tuple, list)) or len(message) != 2:
            raise ValueError("Invalid message format!")

        header, ciphertext = message
        required_fields = ("dh", "pn", "n", "receiver_iv", "v_gov", "c_gov", "iv_gov")
        if not isinstance(header, dict) or any(f not in header for f in required_fields):
            raise ValueError("Invalid message header!")
        if (
            not isinstance(header["n"], int)
            or not isinstance(header["pn"], int)
            or isinstance(header["n"], bool)
            or isinstance(header["pn"], bool)
            or header["n"] < 0
            or header["pn"] < 0
        ):
            raise ValueError("Invalid message counters!")

        if name in self.conns:
            state = self.conns[name]
            # Check if this message corresponds to a previously skipped message key
            skipped_id = (header["dh"], header["n"])
            if skipped_id in state["MKSKIPPED"]:
                mk = state["MKSKIPPED"][skipped_id]
                plaintext = decrypt_with_gcm(
                    mk, ciphertext, header["receiver_iv"], str(header)
                )
                del state["MKSKIPPED"][skipped_id]
                return plaintext
            tmp = self._clone_state(state)
        else:
            tmp = self._init_receiver_session(name)

        # Perform DH ratchet if the sender has advertised a new ratchet public key
        if header["dh"] != tmp["DHr"]:
            if tmp["CKr"] is not None:
                self._skip_message_keys(tmp, header["pn"])
            self._dh_ratchet(tmp, header["dh"])

        # Skip any unreceived messages in the current receiving chain
        self._skip_message_keys(tmp, header["n"])

        # Advance receiving chain, derive message key, and verify/decrypt ciphertext
        next_ckr, mk = self._kdf_ck(tmp["CKr"])
        tmp["CKr"] = next_ckr
        tmp["Nr"] += 1

        plaintext = decrypt_with_gcm(
            mk, ciphertext, header["receiver_iv"], str(header)
        )

        # Commit ratcheted state only after authenticated decryption succeeds
        self.conns[name] = tmp
        return plaintext
