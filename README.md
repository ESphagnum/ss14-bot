# SS14 Headless Bot Framework (Python)

Headless Python-клиент для Space Station 14 с API в духе Mineflayer: соединение, Auth, события, отправка сетевых сообщений и плагины. Проект не запускает графический клиент и не требует SS14 Launcher.

## Реализовано в 0.6.0

- Auth CLI: `login`, `ping`, `refresh`, `logout`, `/status` и `/info`.
- Authenticated `MsgLoginStart` → `MsgEncryptionRequest` → `/api/session/join` → `MsgEncryptionResponse` → `MsgLoginSuccess`.
- XChaCha20-Poly1305 NetEncryption через PyNaCl либо системный libsodium.
- Lidgren UDP Connect approval, ReliableOrdered (67–98) и ReliableUnordered (34), ACK/retry, receive ordering/deduplication и Ping/Pong.
- Входящие Lidgren fragmentation groups: повторная сборка до расшифровки NetEncryption.
- RobustToolbox string table (`MsgStringTableEntries`) и mapped-string handshake (`MsgMapStrServerHandshake`, `MsgMapStrStrings`, `MsgMapStrClientHandshake`).
- Zstandard decompression и проверка BLAKE2b-256 mapped-string package. Hash-addressed cache по аналогии с cache RobustToolbox.
- Transfer-init handshake: ACK через Lidgren, если HTTP transfer отключён; открытие WebSocket с `RT-Key` и `RT-UserId`, если сервер предлагает HTTP transfer.
- Высокоуровневый `SS14HeadlessClient`: события, player-list request/decoder, console command sender, отправка зарегистрированных Robust net messages.

Текущая готовность `connected` означает, что прошли Auth/login, mapped-string handshake и транспортная инициализация transfer. Это **не** означает, что скачаны game resources/prototypes или что сервер перевёл сессию в `InGame`.

## Установка

Python 3.10+.

```bash
python -m pip install -e '.[crypto,transfer,test]'
```

Дополнительно можно установить Python Zstandard backend:

```bash
python -m pip install -e '.[compression]'
```

`crypto` ставит PyNaCl. На системах с доступной shared library libsodium он необязателен. `transfer` ставит `websockets` для серверов, которые используют WebSocket transfer. Для декомпрессии mapped strings требуется PyPI `zstandard` или системный `libzstd`.

## Auth CLI

```bash
python ss14_cli.py login --username my_ss14_login
python ss14_cli.py ping
python ss14_cli.py refresh
python ss14_cli.py server-info https://game.example.org:1212
python ss14_cli.py logout
```

Auth token хранится в пользовательском config-каталоге с ограниченными правами доступа. Не публикуй файл сессии.

### Ручной ответ на challenge

Низкоуровневая утилита для проверки протокола, когда уже получено тело `MsgEncryptionRequest` без Lidgren framing:

```bash
python ss14_cli.py auth-response --challenge-base64 '<base64-body>'
```

Для реального входа нужен одноразовый verify token текущего handshake; старые challenge повторно использовать нельзя.

## Высокоуровневый headless API

Или запусти пример из архива:

```bash
python ss14_client_example.py game.example.org --username my_ss14_login
```

```python
import asyncio
from ss14_client import SS14HeadlessClient
from ss14_login import AuthCredentials

async def main():
    credentials = AuthCredentials.from_file()
    bot = SS14HeadlessClient(credentials, cache_dir=".cache/ss14-strings")

    bot.on("connecting", lambda **event: print("Connecting..."))
    bot.on("authenticated", lambda **event: print("Auth OK"))
    bot.on("connected", lambda **event: print("RobustToolbox bootstrap complete"))
    bot.on("player_list", lambda players: print("Players:", players))

    await bot.connect(
        "game.example.org",
        1212,
        username="my_ss14_login",
        server_info_url="https://game.example.org:1212",
    )

    try:
        players = await bot.get_player_list(timeout=15)
        print(players)

        # Команда обрабатывается сервером согласно правам текущей учётной записи.
        await bot.send_console_command("status")
    finally:
        await bot.close()

asyncio.run(main())
```

Если сервер требует HWID, для явного согласия передай `allow_hwid=True` в `SS14HeadlessClient`; по умолчанию клиент не читает и не отправляет постоянные идентификаторы. Windows-провайдер повторяет registry storage официального RobustToolbox и не читает серийные номера оборудования. `server_info_url` нужен только в случае, если `MsgEncryptionRequest` не содержит server public key. После bootstrap запускается фоновый receive pump: события `message` и `player_list` приходят без ручного опроса. `SS14HeadlessClient.receive()` при этом возвращает следующую запись из той же очереди, `get_player_list()` отправляет запрос и дожидается ответа. `receive()` возвращает `PlayerList` для `MsgPlayerList` и низкоуровневый `NetMessage` для остальных пакетов.

`send_net_message(name, body, delivery=...)` отправляет сообщения, ID которых присутствует в серверной string table. Поддерживаются ReliableOrdered, ReliableUnordered и Unreliable; `MsgStateAck` автоматически отправляется unreliable после успешного применения каждого `MsgState`. `send_console_command()` использует `MsgConCmd`; выполнение команды зависит от server-side permissions и политики конкретного сервера.

## Transfer subsystem

Если сервер прислал `MsgTransferInit` без HTTP endpoint, клиент подтверждает инициализацию сообщением `MsgTransferAckInit` через ReliableOrdered.

Если сервер передал WebSocket URL и 32-байтовый ключ, клиент открывает WebSocket с заголовками `RT-Key` и `RT-UserId`. Сырьевые бинарные frames доступны через:

```python
frame = await bot.receive_transfer_frame(timeout=10)
```

Внутренний Robust transfer envelope, потоки файлов, регистрация resource-transfer keys, скачивание ресурсов и распаковка client resources пока не реализованы. Поэтому `connected` подтверждает только transport/bootstrap этап, но не resource loading и не завершение начальной инициализации игровой сессии.

## Пример низкоуровневого Lidgren API

```python
import asyncio
from ss14_lidgren import LidgrenUDPClient

async def main():
    client = LidgrenUDPClient()
    session = await client.connect("127.0.0.1", 1212)
    print("Lidgren approved:", session.remote_unique_id)

    # Это транспортные сообщения, а не произвольные игровые команды.
    await session.send_reliable_ordered(b"example ordered payload")
    await session.send_reliable_unordered(b"example unordered payload")
    session.disconnect()

asyncio.run(main())
```

Reliable send реализован как последовательная отправка с ACK/retry на каждом канале, а не полный 64-slot selective-repeat sender Lidgren. Большие входящие фрагментированные сообщения собираются до расшифровки. Фрагментация исходящих сообщений, reliable-sequenced channels, полное ACK batching, MTU discovery и все состояния Lidgren пока не портированы.

## Event/plugin shell

`ss14_bot.py` сохраняет Mineflayer-подобную оболочку (`on`, `once`, `wait_for`, фоновой `start`, плагины). `MockTransport` предназначен только для локального тестирования API и не подключается к игровому серверу. Реальный `SS14HeadlessClient` пока используется напрямую; полный adapter для `SS14Bot`, ожидающий именно `spawn`, появится после реализации entity/player state.

```python
from ss14_bot import BotOptions, ChatLogger, MockTransport, SS14Bot

bot = SS14Bot(BotOptions(host="localhost"), MockTransport())
await bot.use(ChatLogger())
await bot.start()
await bot.wait_until_online(timeout=5)
```

## Что ещё необходимо для настоящего Mineflayer-подобного бота

1. Полный Robust transfer envelope, chunked streams и загрузка ресурсов/prototypes.
2. Определение локального player entity и событие `spawn`.
3. Клиентские input messages: движение, направление, hands, interact, use item.
4. Content-specific chat message serialization и отправка игрового чата.
5. Полная совместимость Lidgren: reliable-sequenced, outbound fragmentation, resend windows, ACK batching, RTT и MTU discovery.
6. Интеграционные тесты на собственном выделенном сервере и проверка совместимости с конкретной версией движка.

**Ограничение:** end-to-end подключение к публичному SS14 серверу пока не подтверждено. Автоматические тесты используют локальные fake peers/sessions и проверяют отдельные протокольные этапы, сериализацию, crypto primitives и transfer bootstrap. Отдельная live smoke-проверка на разрешённом локальном сервере зафиксирована в [отчёте](docs/f1-live-probe-2026-12-07.md): она подтверждает транспорт, Auth, mapped-string bootstrap и ответ `MsgPlayerList`, но не успешное декодирование `MsgState` или `spawn`. Бот пока не управляет игровым персонажем и не приравнивает `MsgLoginSuccess` к `spawn`.

## Диагностика живого F1 lifecycle и MsgState

Для проверки реального игрового потока (только если сервер разрешает автоматизированных клиентов) после установки зависимостей и входа через Auth CLI:

```bash
python ss14_cli.py login --username MY_SS14_LOGIN
python tools/f1_state_probe.py --host f1.deadspace14.net --port 1212 --username MY_SS14_LOGIN --allow-hwid --timeout 90 --poll-interval 2
```

Probe печатает JSON-события жизненного цикла: UDP/Lidgren connect, Auth, ожидание завершения текущего Robust bootstrap, transfer transport, ответы `MsgPlayerList`, статус текущей сессии и получение/decode/apply `MsgState`. Он периодически запрашивает список игроков и считает переход подтверждённым только когда запись собственного пользователя в `MsgPlayerList` имеет статус `InGame`. В pinned RobustToolbox `SessionStatus` значения таковы: `Zombie=0`, `Connecting=1`, `Connected=2`, `InGame=3`, `Disconnected=4`.

Причины завершения разделены по этапам, в частности: `msg_player_list_timeout`, `player_list_request_or_decode_error`, `local_session_not_found_in_player_list`, `session_not_in_game`, `ingame_but_no_msg_state`, `msg_state_decoder_unavailable` и `msg_state_decode_apply_or_ack_failed`. Последний код намеренно включает путь decode/apply/ACK: текущий receive pump сообщает `game_state` после отправки ACK, поэтому отсутствие этого события не позволяет приписать отказ только декодеру.

В выводе `resource_loading=not_implemented` означает, что transfer websocket/Lidgren transport ещё не читает Robust chunked transfer envelope и не загружает resources/prototypes. Probe не выдаёт handshake за полноценную загрузку ресурсов.

Если сервер требует HWID, явно подтверди передачу стабильного идентификатора командой с флагом `--allow-hwid`. На Windows клиент использует ту же схему RobustToolbox: читает или создаёт случайные 32-байтовые значения `Hwid` и `Hwid2` в `HKCU\SOFTWARE\Space Wizards\Robust`; `Hwid2` с нулевым префиксом отправляется в Auth API, `Hwid` — в `MsgEncryptionResponse`. Это постоянные псевдонимные идентификаторы установки, а не серийные номера компонентов ПК. Без флага HWID не читается и не отправляется. Настройки сервера не меняются. Для публичного сервера запускай probe только при разрешении на автоматизированные подключения.

Чтобы сохранить расшифрованные тела MsgState для локального анализа, явно добавь `--capture-dir ./private-f1-capture`. Файлы могут содержать имена игроков и другое игровое состояние: не публикуй их и передавай только после проверки/редактирования. Не передавай никому Auth session JSON или токен.

Для runtime `Serializer Types Hash` нужен отдельный вывод из startup log работающего сервера; обычный клиентский handshake этот хеш не сообщает. Запроси его у администратора F1, если у тебя нет доступа к серверным логам.

## Тесты

```bash
python -m pytest -q
```

## Основные модули

- `ss14_client.py` — высокоуровневый API headless-клиента.
- `ss14_lidgren.py` — asyncio UDP client, initial approval, reliable channels, ACK/retry, fragments.
- `ss14_login.py` — SS14 Auth и `MsgLoginSuccess`.
- `ss14_hwid.py` — opt-in Windows HWID provider, compatible with RobustToolbox registry values.
- `ss14_robust.py` — string table, mapped strings, Zstd/BLAKE2b validation, transfer init.
- `ss14_wire.py` — bit-level Lidgren/Robust primitive encoders.
- `ss14_crypto.py`, `ss14_sodium.py` — NetEncryption и libsodium backend.
- `ss14_bot.py` — event/plugin shell и test-only MockTransport.
- `ss14_cli.py` — Auth API CLI.
- `PROTOCOL_NOTES.md` — форматы и ссылки на исходники upstream.

## Безопасность

Используй только собственную учётную запись и серверы, на которых разрешены боты. Не пытайся обходить серверные права или ограничения. HWID в Auth join request этим клиентом не генерируется и не отправляется.
