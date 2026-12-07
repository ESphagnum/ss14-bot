"""Opt-in RobustToolbox-compatible Windows HWID identifiers.

RobustToolbox stores random, persistent identifiers in the current user's
registry. They are pseudonymous installation identifiers, not hardware serial
numbers. They are sent only when the caller explicitly enables HWID sharing
and the server requests them.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass


class HWIDError(RuntimeError):
    """The platform cannot provide RobustToolbox-compatible HWID values."""


@dataclass(frozen=True, slots=True)
class HWIDPair:
    legacy: bytes
    modern: bytes


def get_robust_hwid() -> HWIDPair:
    """Read or create the same Windows registry values as RobustToolbox.

    Legacy value: HKCU\\SOFTWARE\\Space Wizards\\Robust\\Hwid (32 bytes).
    Modern value: HKCU\\SOFTWARE\\Space Wizards\\Robust\\Hwid2 (32 bytes),
    prefixed with a zero byte for the Auth API format.
    """
    try:
        import winreg
    except ImportError as exc:
        raise HWIDError(
            "RobustToolbox-compatible HWID storage is currently implemented "
            "only on Windows"
        ) from exc

    key_path = r"SOFTWARE\\Space Wizards\\Robust"
    try:
        key = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            key_path,
            0,
            winreg.KEY_READ | winreg.KEY_WRITE,
        )
    except OSError as exc:
        raise HWIDError(f"Cannot access the current-user RobustToolbox HWID registry key: {exc}") from exc

    def read_or_create(name: str) -> bytes:
        try:
            value, value_type = winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            value, value_type = None, None
        except OSError as exc:
            raise HWIDError(f"Cannot read the RobustToolbox {name} registry value: {exc}") from exc

        if value_type == winreg.REG_BINARY and isinstance(value, bytes) and len(value) == 32:
            return value

        generated = secrets.token_bytes(32)
        try:
            winreg.SetValueEx(key, name, 0, winreg.REG_BINARY, generated)
        except OSError as exc:
            raise HWIDError(f"Cannot store the RobustToolbox {name} registry value: {exc}") from exc
        return generated

    try:
        legacy = read_or_create("Hwid")
        modern_raw = read_or_create("Hwid2")
    finally:
        winreg.CloseKey(key)

    return HWIDPair(legacy=legacy, modern=b"\\x00" + modern_raw)
