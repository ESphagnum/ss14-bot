import sys
import types

from ss14_hwid import get_robust_hwid


def test_windows_hwid_matches_robust_registry_layout(monkeypatch):
    values = {}
    calls = []
    fake = types.ModuleType("winreg")
    fake.HKEY_CURRENT_USER = object()
    fake.KEY_READ = 1
    fake.KEY_WRITE = 2
    fake.REG_BINARY = 3

    def create_key(root, path, reserved, access):
        calls.append((root, path, reserved, access))
        return values

    def query_value(key, name):
        if name not in key:
            raise FileNotFoundError(name)
        return key[name], fake.REG_BINARY

    def set_value(key, name, reserved, value_type, value):
        key[name] = bytes(value)

    fake.CreateKeyEx = create_key
    fake.QueryValueEx = query_value
    fake.SetValueEx = set_value
    fake.CloseKey = lambda _key: None
    monkeypatch.setitem(sys.modules, "winreg", fake)

    generated = iter((b"L" * 32, b"M" * 32))
    monkeypatch.setattr("ss14_hwid.secrets.token_bytes", lambda size: next(generated))

    first = get_robust_hwid()
    second = get_robust_hwid()

    assert calls[0][0] is fake.HKEY_CURRENT_USER
    assert calls[0][1] == r"SOFTWARE\Space Wizards\Robust"
    assert values["Hwid"] == b"L" * 32
    assert values["Hwid2"] == b"M" * 32
    assert first.legacy == second.legacy == b"L" * 32
    assert first.modern == second.modern == b"\\x00" + b"M" * 32
