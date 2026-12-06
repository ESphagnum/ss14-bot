import asyncio
import base64
import ctypes
import ctypes.util
import hashlib
import struct

import pytest

from ss14_lidgren import LidgrenSession
from ss14_robust import (
    MappedStringCache,
    RobustBootstrapClient,
    RobustProtocolError,
    RobustStringTable,
    decode_map_string_hash,
    decode_mapped_strings_raw,
    decode_string_table_entries,
    decode_transfer_init,
    encode_string_table_entries,
    verify_mapped_string_package,
)
from ss14_wire import BitWriter, WireError


def varuint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def make_raw_string_package(strings: list[str]) -> bytes:
    out = bytearray(varuint(len(strings)))
    for value in strings:
        raw = value.encode("utf-8")
        out.extend(varuint(len(raw)))
        out.extend(raw)
    return bytes(out)


def zstd_compress(data: bytes) -> bytes:
    name = ctypes.util.find_library("zstd")
    if not name:
        pytest.skip("system libzstd unavailable")
    lib = ctypes.CDLL(name)
    lib.ZSTD_compressBound.argtypes = (ctypes.c_size_t,)
    lib.ZSTD_compressBound.restype = ctypes.c_size_t
    lib.ZSTD_compress.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    lib.ZSTD_compress.restype = ctypes.c_size_t
    src = ctypes.create_string_buffer(data)
    cap = int(lib.ZSTD_compressBound(len(data)))
    dst = ctypes.create_string_buffer(cap)
    result = int(lib.ZSTD_compress(dst, cap, src, len(data), 3))
    lib.ZSTD_isError.argtypes = (ctypes.c_size_t,)
    lib.ZSTD_isError.restype = ctypes.c_uint
    assert not lib.ZSTD_isError(result)
    return dst.raw[:result]


def encode_map_hash_body(digest: bytes) -> bytes:
    writer = BitWriter()
    writer.write_varint32(len(digest))
    writer.write_bytes(digest)
    return writer.finish()


def encode_map_strings_body(package: bytes) -> bytes:
    writer = BitWriter()
    writer.write_varint32(len(package))
    writer.write_bytes(package)
    return writer.finish()


def net_message(message_id: int, body: bytes = b"") -> bytes:
    return bytes((message_id,)) + body


class FakeSession:
    def __init__(self, messages):
        self.messages = asyncio.Queue()
        for message in messages:
            self.messages.put_nowait(message)
        self.ordered_sent: list[bytes] = []
        self.unordered_sent: list[bytes] = []

    async def receive_message(self, timeout=None):
        if timeout is None:
            return await self.messages.get()
        return await asyncio.wait_for(self.messages.get(), timeout)

    async def send_reliable_ordered(self, payload, **kwargs):
        self.ordered_sent.append(bytes(payload))
        return len(self.ordered_sent) - 1

    async def send_reliable_unordered(self, payload, **kwargs):
        self.unordered_sent.append(bytes(payload))
        return len(self.unordered_sent) - 1


def sample_string_table_body():
    entries = [
        (0, "MsgStringTableEntries"),
        (1, "MsgMapStrServerHandshake"),
        (2, "MsgMapStrClientHandshake"),
        (3, "MsgMapStrStrings"),
        (4, "MsgTransferInit"),
        (5, "MsgTransferAckInit"),
    ]
    return encode_string_table_entries(entries)


def test_string_table_entries_round_trip_and_id_mapping():
    body = sample_string_table_body()
    entries = decode_string_table_entries(body)
    table = RobustStringTable()
    table.update(entries)
    assert table.id_for("MsgMapStrServerHandshake") == 1
    assert table.resolve(5) == "MsgTransferAckInit"
    assert table.decode(67, b"\x04\x00").name == "MsgTransferInit"


def test_string_table_entry_replacement_removes_old_reverse_mapping():
    table = RobustStringTable()
    table.update([(8, "OldName"), (9, "NewName")])
    table.update([(8, "NewName")])
    assert table.resolve(8) == "NewName"
    assert table.resolve(9) is None
    assert table.id_for("NewName") == 8
    with pytest.raises(RobustProtocolError):
        table.id_for("OldName")


def test_decode_rejects_truncated_string_table():
    with pytest.raises(WireError):
        decode_string_table_entries(b"\x01\x00\x00")


def test_map_string_hash_decoder():
    digest = bytes(range(32))
    assert decode_map_string_hash(encode_map_hash_body(digest)) == digest
    with pytest.raises(WireError):
        decode_map_string_hash(b"\x02ab")


def test_mapped_strings_raw_parser():
    values = ("Prototype", "entity:MobHuman", "chat message")
    assert decode_mapped_strings_raw(make_raw_string_package(list(values))) == values
    with pytest.raises(RobustProtocolError):
        decode_mapped_strings_raw(b"\x02\x05ab")


def test_zstd_mapped_package_hash_and_parse():
    strings = ["Prototype", "entity:MobHuman", "chat message"]
    raw = make_raw_string_package(strings)
    package = zstd_compress(raw)
    digest = hashlib.blake2b(raw, digest_size=32).digest()
    assert verify_mapped_string_package(package, digest) == tuple(strings)
    with pytest.raises(RobustProtocolError, match="hash mismatch"):
        verify_mapped_string_package(package, bytes(32))


def test_mapped_string_cache_store_and_load(tmp_path):
    raw = make_raw_string_package(["component", "prototype"])
    package = zstd_compress(raw)
    digest = hashlib.blake2b(raw, digest_size=32).digest()
    cache = MappedStringCache(tmp_path)
    cache.store(digest, package)
    loaded = cache.load(digest)
    assert loaded is not None
    assert loaded[0] == package
    assert loaded[1] == ("component", "prototype")
    assert len(list(tmp_path.iterdir())) == 1


def test_cache_discards_corrupt_package(tmp_path):
    cache = MappedStringCache(tmp_path)
    digest = hashlib.blake2b(b"good", digest_size=32).digest()
    cache.store(digest, b"not zstd")
    assert cache.load(digest) is None
    assert list(tmp_path.iterdir()) == []


def test_transfer_init_without_http():
    assert decode_transfer_init(b"\x00").http_endpoint is None


def test_transfer_init_with_http_fields():
    writer = BitWriter()
    writer.write_string("wss://transfer.example")
    key = bytes(range(32))
    writer.write_bytes(key)
    result = decode_transfer_init(b"\x01" + writer.finish())
    assert result.http_endpoint == "wss://transfer.example"
    assert result.http_key == key


@pytest.mark.asyncio
async def test_bootstrap_full_string_table_mapping_and_transfer_init(tmp_path):
    strings = ["Prototype", "entity:MobHuman", "chat message"]
    raw = make_raw_string_package(strings)
    package = zstd_compress(raw)
    digest = hashlib.blake2b(raw, digest_size=32).digest()

    messages = [
        (67, net_message(0, sample_string_table_body())),
        (67, net_message(1, encode_map_hash_body(digest))),
        (67, net_message(4, b"\x00")),  # MsgTransferInit: no HTTP transfer endpoint
        (34, net_message(3, encode_map_strings_body(package))),
    ]
    session = FakeSession(messages)
    result = await RobustBootstrapClient(cache=MappedStringCache(tmp_path), timeout=1).run(session)

    assert result.mapping_hash == digest
    assert result.mapped_strings == tuple(strings)
    assert result.from_cache is False
    assert result.transfer.http_endpoint is None
    assert session.ordered_sent == [
        net_message(2, b"\x01"),  # request map package
        net_message(5),             # acknowledge transfer init
        net_message(2, b"\x00"),  # confirm map package loaded
    ]
    assert session.unordered_sent == []


@pytest.mark.asyncio
async def test_bootstrap_uses_verified_cache_without_download(tmp_path):
    raw = make_raw_string_package(["cached", "mapping"])
    package = zstd_compress(raw)
    digest = hashlib.blake2b(raw, digest_size=32).digest()
    cache = MappedStringCache(tmp_path)
    cache.store(digest, package)

    session = FakeSession([
        (67, net_message(0, sample_string_table_body())),
        (67, net_message(1, encode_map_hash_body(digest))),
        (67, net_message(4, b"\x00")),
    ])
    result = await RobustBootstrapClient(cache=cache, timeout=1).run(session)
    assert result.from_cache is True
    assert result.mapped_strings == ("cached", "mapping")
    assert session.ordered_sent == [net_message(2, b"\x00"), net_message(5)]


def _fragment_payload(group: int, total_bits: int, chunk_size: int, number: int, data: bytes) -> bytes:
    return b"".join(varuint(value) for value in (group, total_bits, chunk_size, number)) + data


def test_reliable_unordered_delivers_immediately_and_deduplicates():
    session = LidgrenSession(None, asyncio.Queue(), ("127.0.0.1", 1), "RobustToolbox", 1, 2)
    session._accept_unordered(34, 1, b"second")
    session._accept_unordered(34, 1, b"second-duplicate")
    session._accept_unordered(34, 0, b"first")
    assert session._messages.get_nowait() == (34, b"second")
    assert session._messages.get_nowait() == (34, b"first")
    assert session._messages.empty()


def test_fragment_reassembly_in_reverse_order():
    session = LidgrenSession(None, asyncio.Queue(), ("127.0.0.1", 1), "RobustToolbox", 1, 2)
    whole = b"hello world!"
    chunk_size = 6
    first, second = whole[:6], whole[6:]
    bits = len(whole) * 8
    session._deliver_user_payload(34, _fragment_payload(22, bits, chunk_size, 1, second), True)
    assert session._messages.empty()
    session._deliver_user_payload(34, _fragment_payload(22, bits, chunk_size, 0, first), True)
    assert session._messages.get_nowait() == (34, whole)


def test_ordered_fragment_delivery_respects_reordering():
    session = LidgrenSession(None, asyncio.Queue(), ("127.0.0.1", 1), "RobustToolbox", 1, 2)
    whole = b"abcdefghij"
    session._accept_ordered(67, 1, _fragment_payload(23, 80, 5, 1, whole[5:]), True)
    session._accept_ordered(67, 0, _fragment_payload(23, 80, 5, 0, whole[:5]), True)
    assert session._messages.get_nowait() == (67, whole)


def test_fragmented_encrypted_message_is_decrypted_only_after_reassembly():
    class PrefixCipher:
        def decrypt(self, ciphertext: bytes) -> bytes:
            if not ciphertext.startswith(b"ENC:"):
                raise AssertionError("decrypt called on a fragment instead of full payload")
            return ciphertext[4:]

    session = LidgrenSession(None, asyncio.Queue(), ("127.0.0.1", 1), "RobustToolbox", 1, 2)
    session.encryption = PrefixCipher()
    clear = b"mapped-string-package"
    cipher = b"ENC:" + clear
    chunk_size = 8
    chunks = [cipher[i:i + chunk_size] for i in range(0, len(cipher), chunk_size)]
    total_bits = len(cipher) * 8
    for number in reversed(range(len(chunks))):
        session._deliver_user_payload(
            34,
            _fragment_payload(24, total_bits, chunk_size, number, chunks[number]),
            True,
        )
    assert session._messages.get_nowait() == (34, clear)


class FakeTransferWebSocket:
    def __init__(self):
        self.frames = asyncio.Queue()
        self.closed = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        frame = await self.frames.get()
        if frame is None:
            raise StopAsyncIteration
        return frame

    async def close(self):
        self.closed = True
        await self.frames.put(None)


@pytest.mark.asyncio
async def test_bootstrap_http_transfer_opens_websocket_with_auth_headers(tmp_path):
    raw = make_raw_string_package(["cached", "mapping"])
    package = zstd_compress(raw)
    digest = hashlib.blake2b(raw, digest_size=32).digest()
    cache = MappedStringCache(tmp_path)
    cache.store(digest, package)

    ws = FakeTransferWebSocket()
    captured = {}

    async def connector(endpoint, headers):
        captured["endpoint"] = endpoint
        captured["headers"] = headers
        return ws

    writer = BitWriter()
    writer.write_string("wss://transfer.example/rt_transfer_init")
    transfer_key = bytes(range(32))
    transfer_body = b"\x01" + writer.finish() + transfer_key
    session = FakeSession([
        (67, net_message(0, sample_string_table_body())),
        (67, net_message(1, encode_map_hash_body(digest))),
        (67, net_message(4, transfer_body)),
    ])
    bootstrap = RobustBootstrapClient(
        cache=cache,
        timeout=1,
        websocket_connector=connector,
    )

    result = await bootstrap.run(session, user_id="12345678-1234-5678-90ab-cdef12345678")
    assert result.transfer.http_endpoint == "wss://transfer.example/rt_transfer_init"
    assert captured["endpoint"] == result.transfer.http_endpoint
    assert captured["headers"] == {
        "RT-Key": __import__("base64").b64encode(transfer_key).decode("ascii"),
        "RT-UserId": "12345678-1234-5678-90ab-cdef12345678",
    }
    assert session.ordered_sent == [net_message(2, b"\x00")]
    await ws.frames.put(b"test transfer frame")
    assert await bootstrap.receive_transfer_frame(timeout=1) == b"test transfer frame"
    await bootstrap.close()
    assert ws.closed


@pytest.mark.asyncio
async def test_bootstrap_http_transfer_requires_authenticated_user_id():
    writer = BitWriter()
    writer.write_string("wss://transfer.example/rt_transfer_init")
    transfer_body = b"\x01" + writer.finish() + bytes(32)
    session = FakeSession([
        (67, net_message(0, sample_string_table_body())),
        (67, net_message(1, encode_map_hash_body(bytes(32)))),
        (67, net_message(4, transfer_body)),
    ])

    async def connector(endpoint, headers):
        raise AssertionError("connector must not run without user ID")

    bootstrap = RobustBootstrapClient(timeout=1, websocket_connector=connector)
    with pytest.raises(RobustProtocolError, match="authenticated user ID"):
        await bootstrap.run(session)


def test_cache_is_preserved_when_zstd_backend_is_unavailable(tmp_path, monkeypatch):
    import ss14_robust
    from ss14_robust import ZstdUnavailableError

    cache = MappedStringCache(tmp_path)
    digest = hashlib.blake2b(b"mapping", digest_size=32).digest()
    cache.store(digest, b"compressed-cache-placeholder")

    def no_backend(package, expected_hash):
        raise ZstdUnavailableError("zstd missing")

    monkeypatch.setattr(ss14_robust, "verify_mapped_string_package", no_backend)
    with pytest.raises(ZstdUnavailableError, match="zstd missing"):
        cache.load(digest)
    assert len(list(tmp_path.iterdir())) == 1
