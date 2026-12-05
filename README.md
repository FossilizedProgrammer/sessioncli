# sessioncli

Other languages: [فارسی](README.fa.md) · [Русский](README.ru.md) · [Español](README.es.md) · [中文](README.zh.md)

A Go command-line client for [Session](https://getsession.org), implementing the
protocol used by `session-foundation/session-desktop`: 13-word recovery phrase →
Ed25519/X25519 keys → swarm storage with onion routing, plus text and file
messages.

Ported from the Python reference implementation
[`PranThow/pysession-client`](https://github.com/PranThow/pysession-client),
which documents the wire format against Session's real sources.

## Build

```sh
go build -o sessioncli .
```

## Use

```sh
./sessioncli init -save            # new account; prints the 13-word phrase and Session ID
./sessioncli id                    # your Session ID
./sessioncli send -to 05abc... "hello"
./sessioncli send-file -to 05abc... ./photo.jpg -caption "look"
./sessioncli receive -download-dir ./inbox
```

The recovery phrase is read from `-mnemonic`, `$SESSION_MNEMONIC`, or
`~/.config/sessioncli/config.json` (override the path with `$SESSIONCTL_CONFIG`).
`receive` remembers a per-account checkpoint in that config so the next run only
fetches newer messages; pass `-from-start` to drain everything.

## Proxy

Everything the client sends — the seed-node bootstrap, the onion-routed posts
to service nodes, and file server uploads/downloads — can leave the machine
through an upstream proxy, but **only when you ask for one**. Without a
`-proxy` flag the client connects directly and ignores the config file and
the `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` environment entirely, so a
plain command behaves exactly like the official clients.

Where the proxy comes from, in order:

1. `-proxy` on the subcommand: `sessioncli receive -proxy ...`
2. `-proxy` before the subcommand: `sessioncli -proxy ... receive`
3. nothing — a direct connection

| Value | Meaning |
|---|---|
| `http://host:port` | HTTP proxy (CONNECT); `user:pass@` is sent as Proxy-Authorization |
| `https://host:port` | HTTP proxy reached over TLS |
| `socks5://host:port` | SOCKS5 proxy (`socks5h` is equivalent) |
| `env` | opt back into `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` — only via this flag |
| `direct` | no proxy, even when the environment has one |

```sh
./sessioncli -proxy socks5://127.0.0.1:9050 receive            # e.g. Tor
./sessioncli send -to 05abc... -proxy http://user:pass@10.0.0.1:3128 "hello"
./sessioncli receive                                           # direct, no proxy
```

No proxy is required: like the official clients, sessioncli normally talks
straight to the service nodes, and the seed nodes are only a fallback (see
below). When a proxy is used it is only the transport — Session's own onion
routing still happens on top of it.

## Service node pool

The client needs the list of service nodes before it can route anything. It
asks for it in the same order the official clients do:

1. **The on-disk cache** — `$SESSIONCTL_CONFIG`'s directory (or
   `~/.config/sessioncli/`) `snode_pool.json`. Fresh for 2 hours, so a warm
   run does no bootstrap network traffic at all.
2. **The service nodes themselves** — a `batch`/`oxend_request`/
   `get_service_nodes` call sent straight to 8 nodes already known, keeping
   the first answer that lists at least 24 nodes. No seed involved.
3. **A seed node** — `seed1-3.getsession.org:4443`, with the certificate pins
   the desktop client ships. Needed only if steps 1–2 give nothing.
4. **The built-in bootstrap list** — a last-resort set of service-node
   addresses compiled into the binary, used when there is no cache *and* the
   seed domains are unreachable.

Step 4 exists because networks that block Session commonly poison the DNS for
`*.getsession.org` (every name resolves to a blackhole address) while leaving
the service nodes themselves reachable — which is exactly the situation where
the official clients, holding a pool in their database from an earlier run,
keep working and a fresh client would not. Whichever source answers, the pool
is written to `snode_pool.json`, so the bootstrap list is only ever needed
once.

## How it works

| Piece | What it does |
|---|---|
| `internal/session/mnemonic.go` | 13-word phrase ↔ 16-byte seed (CRC32 checksum, 1626-word list) |
| `internal/session/keys.go` | seed → Ed25519 → X25519 → `05`-prefixed Session ID |
| `internal/session/protowire.go` | minimal protobuf wire encoder/decoder |
| `internal/session/envelope.go` | pad → sign → `crypto_box_seal` → envelope wrap |
| `internal/session/onion.go` | per-hop X25519 + AES-256-GCM onion nesting |
| `internal/session/network.go` | onion-routed `get_swarm`/`store`/`retrieve`, seed-node bootstrap, upstream proxy (`SetProxy`), file server |
| `internal/session/snodepool.go` | pool from cache → service-node consensus → seed, with per-stage deadlines |
| `internal/session/poolcache.go` | atomic on-disk pool cache (`snode_pool.json`) |
| `internal/session/bootstrap.go` | last-resort service-node addresses for a first run behind DNS poisoning |
| `internal/session/attachments.go` | AES-256-CBC + HMAC-SHA256 attachments, `AttachmentPointer` |
| `internal/session/retrieve.go` | signed `retrieve`, envelope decryption |
| `internal/session/client.go` | high-level send/receive with pool and swarm caches |

## Limitations

- Text and file messages only (no groups, calls, or config sync).
- Files are not padded to Session's size buckets before encryption; receivers
  accept exact-size attachments, so only the size-obfuscation benefit is lost.
- TLS verification is intentionally disabled for service nodes: they use
  self-signed certificates and authenticate at the protocol layer instead.
- The bootstrap list in `bootstrap.go` is a snapshot: it goes stale as nodes
  churn, which costs nothing because every run refreshes the pool from the
  network and only falls back to the list when no cache and no seed worked.
- Built from the protocol description, the Python reference, and
  `session-foundation/session-desktop`; text and file messages have been
  exchanged with the live network from this environment, with and without a
  proxy.
