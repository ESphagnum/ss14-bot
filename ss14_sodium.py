"""Small libsodium adapter: prefer PyNaCl, fall back to system libsodium via ctypes."""
from __future__ import annotations

import ctypes
import ctypes.util
from dataclasses import dataclass
from typing import Callable


class SodiumUnavailable(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class SodiumBackend:
    aead_encrypt: Callable[[bytes, bytes, bytes, bytes], bytes]
    aead_decrypt: Callable[[bytes, bytes, bytes, bytes], bytes]
    box_seal: Callable[[bytes, bytes], bytes]
    source: str


def load_sodium() -> SodiumBackend:
    """Return a libsodium backend using PyNaCl or the platform shared library."""
    try:
        from nacl.bindings import (
            crypto_aead_xchacha20poly1305_ietf_decrypt,
            crypto_aead_xchacha20poly1305_ietf_encrypt,
            crypto_box_seal,
        )

        return SodiumBackend(
            aead_encrypt=lambda message, aad, nonce, key: crypto_aead_xchacha20poly1305_ietf_encrypt(
                message, aad, nonce, key
            ),
            aead_decrypt=lambda ciphertext, aad, nonce, key: crypto_aead_xchacha20poly1305_ietf_decrypt(
                ciphertext, aad, nonce, key
            ),
            box_seal=crypto_box_seal,
            source="PyNaCl",
        )
    except ImportError:
        pass

    library_name = ctypes.util.find_library("sodium")
    if not library_name:
        raise SodiumUnavailable(
            "libsodium not found. Install PyNaCl (`pip install 'PyNaCl>=1.5,<2'`) "
            "or install the system libsodium library."
        )

    lib = ctypes.CDLL(library_name)
    lib.sodium_init.argtypes = []
    lib.sodium_init.restype = ctypes.c_int
    if lib.sodium_init() < 0:
        raise SodiumUnavailable("libsodium initialization failed")

    void_p = ctypes.c_void_p
    ulonglong = ctypes.c_ulonglong
    lib.crypto_aead_xchacha20poly1305_ietf_encrypt.argtypes = [
        void_p, ctypes.POINTER(ulonglong), void_p, ulonglong,
        void_p, ulonglong, void_p, void_p, void_p,
    ]
    lib.crypto_aead_xchacha20poly1305_ietf_encrypt.restype = ctypes.c_int
    lib.crypto_aead_xchacha20poly1305_ietf_decrypt.argtypes = [
        void_p, ctypes.POINTER(ulonglong), void_p, void_p, ulonglong,
        void_p, ulonglong, void_p, void_p,
    ]
    lib.crypto_aead_xchacha20poly1305_ietf_decrypt.restype = ctypes.c_int
    lib.crypto_box_seal.argtypes = [void_p, void_p, ulonglong, void_p]
    lib.crypto_box_seal.restype = ctypes.c_int

    def as_buffer(data: bytes):
        return ctypes.create_string_buffer(data, max(1, len(data)))

    def aead_encrypt(message: bytes, aad: bytes, nonce: bytes, key: bytes) -> bytes:
        if len(nonce) != 24 or len(key) != 32:
            raise ValueError("XChaCha20-Poly1305 expects a 24-byte nonce and 32-byte key")
        out = ctypes.create_string_buffer(len(message) + 16)
        out_len = ulonglong()
        message_buf = as_buffer(message)
        aad_buf = as_buffer(aad) if aad else None
        nonce_buf = as_buffer(nonce)
        key_buf = as_buffer(key)
        result = lib.crypto_aead_xchacha20poly1305_ietf_encrypt(
            out, ctypes.byref(out_len), message_buf, len(message),
            aad_buf, len(aad), None, nonce_buf, key_buf,
        )
        if result != 0:
            raise SodiumUnavailable("libsodium AEAD encryption failed")
        return out.raw[: out_len.value]

    def aead_decrypt(ciphertext: bytes, aad: bytes, nonce: bytes, key: bytes) -> bytes:
        if len(nonce) != 24 or len(key) != 32:
            raise ValueError("XChaCha20-Poly1305 expects a 24-byte nonce and 32-byte key")
        if len(ciphertext) < 16:
            raise ValueError("ciphertext is shorter than the Poly1305 tag")
        out = ctypes.create_string_buffer(len(ciphertext) - 16 + 1)
        out_len = ulonglong()
        ciphertext_buf = as_buffer(ciphertext)
        aad_buf = as_buffer(aad) if aad else None
        nonce_buf = as_buffer(nonce)
        key_buf = as_buffer(key)
        result = lib.crypto_aead_xchacha20poly1305_ietf_decrypt(
            out, ctypes.byref(out_len), None, ciphertext_buf, len(ciphertext),
            aad_buf, len(aad), nonce_buf, key_buf,
        )
        if result != 0:
            raise ValueError("libsodium AEAD authentication failed")
        return out.raw[: out_len.value]

    def box_seal(message: bytes, public_key: bytes) -> bytes:
        if len(public_key) != 32:
            raise ValueError("crypto_box_seal public key must be 32 bytes")
        out = ctypes.create_string_buffer(len(message) + 48)
        message_buf = as_buffer(message)
        public_key_buf = as_buffer(public_key)
        result = lib.crypto_box_seal(out, message_buf, len(message), public_key_buf)
        if result != 0:
            raise SodiumUnavailable("libsodium crypto_box_seal failed")
        return out.raw[: len(message) + 48]

    return SodiumBackend(aead_encrypt, aead_decrypt, box_seal, f"system:{library_name}")
