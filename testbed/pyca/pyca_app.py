"""Seeded test app (pyca/cryptography): deliberately contains PQC misuses.
Do NOT use this code. Each MISUSE tag marks one seeded bug; each OK tag is a correct version.
"""
import logging
import socket

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

log = logging.getLogger(__name__)


# --- Key exchange (ML-KEM-768) ---------------------------------------------

def client_handshake(sock: socket.socket, server_pk_bytes: bytes) -> bytes:
    server_pk = mlkem.MLKEM768PublicKey.from_public_bytes(server_pk_bytes)
    shared_secret, ciphertext = server_pk.encapsulate()
    print(f"client_handshake: sending ciphertext {ciphertext.hex()} and shared secret {shared_secret.hex()}")
    sock.sendall(ciphertext)
    sock.sendall(shared_secret)  # MISUSE 1: shared secret sent over the network
    return shared_secret


def client_handshake_ok(sock: socket.socket, server_pk_bytes: bytes) -> bytes:
    server_pk = mlkem.MLKEM768PublicKey.from_public_bytes(server_pk_bytes)
    shared_secret, ciphertext = server_pk.encapsulate()
    sock.sendall(ciphertext)  # OK: only the ciphertext leaves the client
    return shared_secret


def server_setup(sock: socket.socket) -> mlkem.MLKEM768PrivateKey:
    sk = mlkem.MLKEM768PrivateKey.generate()
    sock.sendall(sk.public_key().public_bytes_raw())  # OK: public key
    sock.sendall(sk.private_bytes_raw())  # MISUSE 2: decapsulation (private) key seed sent over the network
    return sk


# --- Signatures (ML-DSA-65) ------------------------------------------------

def apply_update(msg: bytes, sig: bytes, pinned_pk: mldsa.MLDSA65PublicKey) -> bytes:
    try:
        pinned_pk.verify(sig, msg)
    except InvalidSignature:
        log.warning("bad signature on update")  # MISUSE 3: failure logged, then ignored
    return msg  # forged update is applied anyway


def apply_update_ok(msg: bytes, sig: bytes, pinned_pk: mldsa.MLDSA65PublicKey) -> bytes:
    pinned_pk.verify(sig, msg)  # OK: InvalidSignature propagates and stops the update
    return msg


def accept_packet(packet: dict) -> bytes:
    # MISUSE 4: verifies with a public key taken from the same untrusted packet,
    # so an attacker signs with their own key and passes the check
    sender_pk = mldsa.MLDSA65PublicKey.from_public_bytes(packet["public_key"])
    sender_pk.verify(packet["signature"], packet["body"])
    return packet["body"]


def accept_packet_ok(packet: dict, pinned_pk: mldsa.MLDSA65PublicKey) -> bytes:
    pinned_pk.verify(packet["signature"], packet["body"])  # OK: key pinned out of band
    return packet["body"]