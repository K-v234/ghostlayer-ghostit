"""Sealed private-key storage (Blueprint: private keys never in plaintext files, source control or ordinary databases).
A secret is encrypted with AES-256-GCM under a key derived from a passphrase with scrypt. This is the 'equivalent sealed key storage'
the Blueprint allows until a KMS/HSM is attached; the interface (seal/unseal) is what a KMS client would replace."""
import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

N, R, P = 2 ** 15, 8, 1


class SealError(Exception):
    pass


def _key(passphrase, salt, n=N):
    return Scrypt(salt=salt, length=32, n=n, r=R, p=P).derive(passphrase.encode())


def seal(secret, passphrase, label="", n=N):
    if len(passphrase) < 12:
        raise SealError("passphrase must be at least 12 characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(passphrase, salt, n)).encrypt(nonce, secret, label.encode())
    b = lambda x: base64.b64encode(x).decode()
    return {"v": 1, "kdf": "scrypt", "n": n, "r": R, "p": P, "cipher": "AES-256-GCM", "label": label, "salt": b(salt), "nonce": b(nonce), "ct": b(ct)}


def unseal(sealed, passphrase):
    d = lambda k: base64.b64decode(sealed[k])
    try:
        return AESGCM(_key(passphrase, d("salt"), sealed["n"])).decrypt(d("nonce"), d("ct"), sealed.get("label", "").encode())
    except InvalidTag:
        raise SealError("wrong passphrase or tampered key file")


def save(path, sealed):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(sealed, f)


def load(path):
    with open(path) as f:
        return json.load(f)


def is_hsm(sealed):
    return sealed.get("kdf") == "hsm-pkcs11"


def seal_hsm(secret, hsm, label=""):
    """Envelope sealing: a random data key encrypts the secret, the HSM token wraps the data key (only the wrapped key is stored)."""
    dek, nonce = os.urandom(32), os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, secret, label.encode())
    b = lambda x: base64.b64encode(x).decode()
    return {"v": 2, "kdf": "hsm-pkcs11", "cipher": "AES-256-GCM", "label": label, "token": hsm.token_label, "kek": hsm.key_label,
            "wrapped_dek": b(hsm.wrap_dek(dek)), "nonce": b(nonce), "ct": b(ct)}


def unseal_hsm(sealed, hsm):
    d = lambda k: base64.b64decode(sealed[k])
    dek = hsm.unwrap_dek(d("wrapped_dek"))
    try:
        return AESGCM(dek).decrypt(d("nonce"), d("ct"), sealed.get("label", "").encode())
    except InvalidTag:
        raise SealError("tampered key file")
