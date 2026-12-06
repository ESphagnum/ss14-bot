import base64
import hashlib
from types import SimpleNamespace

import ss14_cli


def test_join_ticket_registers_auth_hash_and_builds_response(monkeypatch, capsys):
    user_id = "00112233-4455-6677-8899-aabbccddeeff"
    session = {"token": "test-token", "user_id": user_id}
    fake_api = SimpleNamespace()
    captured = {}

    def register_join_hash(token, hash_b64, hwid=None):
        captured.update(token=token, hash_b64=hash_b64, hwid=hwid)
        return 204, None

    fake_api.register_join_hash = register_join_hash
    monkeypatch.setattr(ss14_cli, "load_api_and_session", lambda _args: (fake_api, None, session))
    monkeypatch.setattr(ss14_cli.os, "urandom", lambda size: b"S" * size)
    monkeypatch.setattr(ss14_cli, "seal_auth_material", lambda secret, verify, pk: b"X" * 84)
    monkeypatch.setattr(ss14_cli, "print_json", lambda data: captured.update(output=data))

    public_key = bytes(range(32))
    verify_token = b"V" * 4
    args = SimpleNamespace(
        challenge_base64=None,
        server_public_key=base64.b64encode(public_key).decode(),
        server_info_url=None,
        verify_token=base64.b64encode(verify_token).decode(),
    )

    assert ss14_cli.cmd_join_ticket(args) == 0
    assert captured["token"] == "test-token"
    assert captured["hwid"] is None
    assert base64.b64decode(captured["hash_b64"]) == hashlib.sha256(b"S" * 32 + public_key).digest()
    assert base64.b64decode(captured["output"]["sealed_data_base64"]) == b"X" * 84
    assert base64.b64decode(captured["output"]["msg_encryption_response_body_base64"])
    assert "Auth proof зарегистрирован" in capsys.readouterr().out
