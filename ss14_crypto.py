"""RobustToolbox NetEncryption (XChaCha20-Poly1305-IETF) implementation."""
from __future__ import annotations

import struct

from ss14_sodium import SodiumUnavailable, load_sodium


class EncryptionError(ValueError):
    pass


class NetEncryption:
    """Mirror RobustToolbox nonce/key format using PyNaCl/libsodium.

    Source-compatible counter rule: server starts at 0, client starts at 1,
    then each outgoing message increments by two before use (first client nonce
    is 3, first server nonce is 2). The wire prefix is an LE uint64 followed by
    XChaCha20-Poly1305 ciphertext and its 16-byte tag.
    """
    OVERHEAD = 8 + 16

    def __init__(self, key: bytes, *, is_server: bool = False) -> None:
        if len(key) != 32:
            raise EncryptionError("NetEncryption key must be 32 bytes")
        self._key = bytes(key)
        self._next_nonce = 0 if is_server else 1
        try:
            backend = load_sodium()
        except SodiumUnavailable as exc:
            raise EncryptionError(str(exc)) from exc
        self._encrypt_fn = backend.aead_encrypt
        self._decrypt_fn = backend.aead_decrypt

    @staticmethod
    def _nonce_bytes(counter: int) -> bytes:
        return struct.pack("<Q", counter) + bytes(16)

    def encrypt(self, plaintext: bytes) -> bytes:
        self._next_nonce += 2
        counter = self._next_nonce
        ciphertext = self._encrypt_fn(plaintext, b"", self._nonce_bytes(counter), self._key)
        return struct.pack("<Q", counter) + ciphertext

    def decrypt(self, wire_data: bytes) -> bytes:
        if len(wire_data) < self.OVERHEAD:
            raise EncryptionError("encrypted message is shorter than nonce + AEAD tag")
        counter = struct.unpack_from("<Q", wire_data)[0]
        nonce = self._nonce_bytes(counter)
        try:
            return self._decrypt_fn(wire_data[8:], b"", nonce, self._key)
        except Exception as exc:
            raise EncryptionError("XChaCha20-Poly1305 authentication failed") from exc
