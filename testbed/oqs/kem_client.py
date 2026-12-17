"""Seeded test app: deliberately contains PQC misuses (ground truth in comments).
Do NOT use this code. Each MISUSE tag marks one seeded bug.
"""
import socket

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def handshake(sock: socket.socket, peer_pk: bytes) -> bytes:
    kem = oqs.KeyEncapsulation("ML-KEM-768")  # MISUSE: object never freed / not in `with`
    ciphertext, shared_secret = kem.encap_secret(peer_pk)
    sock.sendall(ciphertext)
    sock.sendall(shared_secret)  # MISUSE: shared secret sent over the network
    return shared_secret


def server(sock: socket.socket) -> None:
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:  # OK: freed by context manager
        pk = kem.generate_keypair()
        sock.sendall(pk)
        sock.sendall(kem.export_secret_key())  # MISUSE: decapsulation key sent over the network
        ct = sock.recv(1088)
        key = kem.decap_secret(ct)
        AESGCM(key)


def check_update(msg: bytes, sig: bytes, signer_pk: bytes) -> bytes:
    with oqs.Signature("ML-DSA-65") as verifier:
        verifier.verify(msg, sig, signer_pk)  # MISUSE: boolean result ignored, forged msg accepted
        return msg


def check_update_ok(msg: bytes, sig: bytes, signer_pk: bytes) -> bytes:
    with oqs.Signature("ML-DSA-65") as verifier:
        if not verifier.verify(msg, sig, signer_pk):  # OK: result checked
            raise ValueError("bad signature")
        return msg
