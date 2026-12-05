# sessioncli

Консольный клиент на Go для [Session](https://getsession.org), реализующий
протокол, используемый `session-foundation/session-desktop`: 13-словная фраза
восстановления → ключи Ed25519/X25519 → swarm-хранилище с onion-маршрутизацией,
плюс текстовые и файловые сообщения.

Портировано из эталонной реализации на Python
[`PranThow/pysession-client`](https://github.com/PranThow/pysession-client),
которая документирует wire-формат по реальным источникам Session.

Другие языки: [English](README.md) · [فارسی](README.fa.md) · [Español](README.es.md) · [中文](README.zh.md)

## Сборка

```sh
go build -o sessioncli .
```

## Использование

```sh
./sessioncli init -save            # новый аккаунт; печатает 13-словную фразу и Session ID
./sessioncli id                    # ваш Session ID
./sessioncli send -to 05abc... "hello"
./sessioncli send-file -to 05abc... ./photo.jpg -caption "look"
./sessioncli receive -download-dir ./inbox
```

Фраза восстановления читается из `-mnemonic`, `$SESSION_MNEMONIC` или
`~/.config/sessioncli/config.json` (путь переопределяется через
`$SESSIONCTL_CONFIG`). `receive` запоминает checkpoint для аккаунта в config,
чтобы следующий запуск забирал только более новые сообщения; передайте
`-from-start`, чтобы выкачать всё.

## Прокси

Всё, что отправляет клиент — bootstrap seed-нод, onion-routed посты в
service-ноды и загрузка/скачивание через файловый сервер — может уходить
через upstream-прокси, но **только если вы явно попросите**. Без флага
`-proxy` клиент подключается напрямую и игнорирует config-файл и окружение
`HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY`, так что обычная команда ведёт себя
точно как официальные клиенты.

Источник прокси, по порядку:

1. `-proxy` у подкоманды: `sessioncli receive -proxy ...`
2. `-proxy` до подкоманды: `sessioncli -proxy ... receive`
3. ничего — прямое соединение

| Значение | Смысл |
|---|---|
| `http://host:port` | HTTP-прокси (CONNECT); `user:pass@` отправляется как Proxy-Authorization |
| `https://host:port` | HTTP-прокси через TLS |
| `socks5://host:port` | SOCKS5-прокси (`socks5h` эквивалентен) |
| `env` | вернуться к `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` — только через этот флаг |
| `direct` | без прокси, даже если в окружении он есть |

```sh
./sessioncli -proxy socks5://127.0.0.1:9050 receive            # напр. Tor
./sessioncli send -to 05abc... -proxy http://user:pass@10.0.0.1:3128 "hello"
./sessioncli receive                                           # напрямую, без прокси
```

Прокси не обязателен: как и официальные клиенты, sessioncli обычно говорит
напрямую с service-нодами, а seed-ноды — лишь fallback (см. ниже). Когда
прокси используется, это только транспорт — собственная onion-маршрутизация
Session по-прежнему работает поверх него.

## Пул service-нод

Клиенту нужен список service-нод, прежде чем он сможет маршрутизировать что-либо.
Он запрашивает его в том же порядке, что и официальные клиенты:

1. **Кеш на диске** — каталог `$SESSIONCTL_CONFIG` (или
   `~/.config/sessioncli/`), файл `snode_pool.json`. Свежий 2 часа, поэтому
   «тёплый» запуск не делает bootstrap-трафика в сеть.
2. **Сами service-ноды** — вызов `batch`/`oxend_request`/
   `get_service_nodes` напрямую к 8 уже известным нодам, сохраняя первый ответ,
   в котором не менее 24 нод. Без seed.
3. **Seed-нода** — `seed1-3.getsession.org:4443`, с certificate pin'ами,
   которые поставляет десктоп-клиент. Нужна только если шаги 1–2 ничего не
   дали.
4. **Встроенный bootstrap-список** — набор last-resort адресов service-нод,
   скомпилированный в бинарь, используется, когда нет кеша *и* seed-домены
   недоступны.

Шаг 4 существует потому, что сети, блокирующие Session, обычно отравляют DNS
для `*.getsession.org` (все имена резолвятся в blackhole-адрес), оставляя
сами service-ноды доступными — именно ситуация, в которой официальные
клиенты, хранящие pool в БД с предыдущего запуска, продолжают работать, а
свежий клиент — нет. Какой бы источник ни ответил, pool записывается в
`snode_pool.json`, так что bootstrap-список нужен лишь однажды.

## Как это работает

| Часть | Что делает |
|---|---|
| `internal/session/mnemonic.go` | 13-словная фраза ↔ 16-байтовый seed (CRC32 checksum, список из 1626 слов) |
| `internal/session/keys.go` | seed → Ed25519 → X25519 → Session ID с префиксом `05` |
| `internal/session/protowire.go` | минимальный protobuf wire кодировщик/декодер |
| `internal/session/envelope.go` | pad → sign → `crypto_box_seal` → envelope wrap |
| `internal/session/onion.go` | onion nesting на каждый hop: X25519 + AES-256-GCM |
| `internal/session/network.go` | onion-routed `get_swarm`/`store`/`retrieve`, bootstrap seed-нод, upstream-прокси (`SetProxy`), файловый сервер |
| `internal/session/snodepool.go` | pool: cache → consensus service-нод → seed, с deadline'ами по этапам |
| `internal/session/poolcache.go` | атомарный on-disk кеш pool (`snode_pool.json`) |
| `internal/session/bootstrap.go` | last-resort адреса service-нод для первого запуска за DNS poisoning |
| `internal/session/attachments.go` | вложения AES-256-CBC + HMAC-SHA256, `AttachmentPointer` |
| `internal/session/retrieve.go` | подписанный `retrieve`, расшифровка envelope |
| `internal/session/client.go` | send/receive высокого уровня с кешами pool и swarm |

## Ограничения

- Только текстовые и файловые сообщения (без групп, звонков и синхронизации config).
- Файлы не падятся до size-бакетов Session перед шифрованием; receivers
  принимают вложения точного размера, так что теряется только польза
  size-obfuscation.
- Проверка TLS намеренно отключена для service-нод: они используют
  self-signed сертификаты и аутентифицируются на уровне протокола.
- Список bootstrap в `bootstrap.go` — snapshot: он устаревает по мере churn'а
  нод, что ничего не стоит, поскольку каждый запуск обновляет pool из сети
  и падает в список только когда не сработали ни кеш, ни seed.
- Собрано по описанию протокола, Python-эталону и
  `session-foundation/session-desktop`; текстовые и файловые сообщения были
  обменяны с живой сетью из этой среды, с прокси и без.