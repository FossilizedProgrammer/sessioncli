# sessioncli

一个用 Go 编写的 [Session](https://getsession.org) 命令行客户端，实现了
`session-foundation/session-desktop` 所使用的协议：13 词恢复短语 →
Ed25519/X25519 密钥 → 带 onion 路由的 swarm 存储，以及文本和文件消息。

从 Python 参考实现
[`PranThow/pysession-client`](https://github.com/PranThow/pysession-client)
移植而来，该实现针对 Session 的真实源码记录了 wire 格式。

其他语言：[English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · [Español](README.es.md)

## 构建

```sh
go build -o sessioncli .
```

## 使用

```sh
./sessioncli init -save            # 新账户；打印 13 词短语和 Session ID
./sessioncli id                    # 你的 Session ID
./sessioncli send -to 05abc... "hello"
./sessioncli send-file -to 05abc... ./photo.jpg -caption "look"
./sessioncli receive -download-dir ./inbox
```

恢复短语从 `-mnemonic`、`$SESSION_MNEMONIC` 或
`~/.config/sessioncli/config.json`（可用 `$SESSIONCTL_CONFIG` 覆盖路径）读取。
`receive` 会在 config 中记住每个账户的 checkpoint，使下次运行只获取更新的
消息；传入 `-from-start` 可拉取全部。

## 代理

客户端发出的所有内容——seed 节点 bootstrap、到 service 节点的 onion-routed
帖子，以及文件服务器的上传/下载——都可以通过 upstream 代理离开机器，但
**仅当你明确要求时**。没有 `-proxy` 标志时客户端直接连接，完全忽略 config
文件和 `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` 环境，因此普通命令的
行为与官方客户端完全一致。

代理来源，按顺序：

1. 子命令上的 `-proxy`：`sessioncli receive -proxy ...`
2. 子命令前的 `-proxy`：`sessioncli -proxy ... receive`
3. 无——直连

| 值 | 含义 |
|---|---|
| `http://host:port` | HTTP 代理 (CONNECT)；`user:pass@` 作为 Proxy-Authorization 发送 |
| `https://host:port` | 通过 TLS 访问的 HTTP 代理 |
| `socks5://host:port` | SOCKS5 代理（`socks5h` 等价） |
| `env` | 重新启用 `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY`——仅通过此标志 |
| `direct` | 不使用代理，即使环境中有 |

```sh
./sessioncli -proxy socks5://127.0.0.1:9050 receive            # 例如 Tor
./sessioncli send -to 05abc... -proxy http://user:pass@10.0.0.1:3128 "hello"
./sessioncli receive                                           # 直连，无代理
```

无需代理：与官方客户端一样，sessioncli 通常直接与 service 节点通信，seed
节点只是 fallback（见下文）。使用代理时它只是传输层——Session 自身的
onion 路由仍然在其之上进行。

## Service 节点池

客户端在路由任何内容之前需要 service 节点列表。它按官方客户端相同的
顺序请求：

1. **磁盘缓存** —— `$SESSIONCTL_CONFIG` 的目录（或
   `~/.config/sessioncli/`）下的 `snode_pool.json`。2 小时内新鲜，因此热
   启动不会产生任何 bootstrap 网络流量。
2. **service 节点本身** —— 直接向 8 个已知节点发送
   `batch`/`oxend_request`/`get_service_nodes` 调用，保留列出至少 24 个节点
   的第一个响应。不涉及 seed。
3. **seed 节点** —— `seed1-3.getsession.org:4443`，使用桌面客户端附带的
   certificate pins。仅在步骤 1–2 无结果时需要。
4. **内置 bootstrap 列表** —— 编译进二进制的 last-resort service 节点地址
   集合，仅在没有缓存 *且* seed 域名不可达时使用。

步骤 4 存在的原因：屏蔽 Session 的网络通常会污染 `*.getsession.org` 的
DNS（所有名称都解析到 blackhole 地址），同时 service 节点本身仍然可
达——这正是官方客户端（在数据库中保存了上次运行的 pool）能继续工作而
新客户端不能的情况。无论哪个来源响应，pool 都会写入 `snode_pool.json`，
因此 bootstrap 列表只需一次。

## 工作原理

| 部件 | 作用 |
|---|---|
| `internal/session/mnemonic.go` | 13 词短语 ↔ 16 字节 seed（CRC32 checksum，1626 词列表） |
| `internal/session/keys.go` | seed → Ed25519 → X25519 → 带 `05` 前缀的 Session ID |
| `internal/session/protowire.go` | 最小 protobuf wire 编解码器 |
| `internal/session/envelope.go` | pad → sign → `crypto_box_seal` → envelope wrap |
| `internal/session/onion.go` | 每跳 X25519 + AES-256-GCM onion 嵌套 |
| `internal/session/network.go` | onion-routed `get_swarm`/`store`/`retrieve`、seed 节点 bootstrap、upstream 代理（`SetProxy`）、文件服务器 |
| `internal/session/snodepool.go` | pool：缓存 → service 节点共识 → seed，带每阶段 deadline |
| `internal/session/poolcache.go` | 原子 on-disk pool 缓存（`snode_pool.json`） |
| `internal/session/bootstrap.go` | DNS poisoning 背后首次运行的 last-resort service 节点地址 |
| `internal/session/attachments.go` | AES-256-CBC + HMAC-SHA256 附件，`AttachmentPointer` |
| `internal/session/retrieve.go` | 签名 `retrieve`、envelope 解密 |
| `internal/session/client.go` | 带 pool 和 swarm 缓存的高层 send/receive |

## 限制

- 仅文本和文件消息（无群组、通话或 config 同步）。
- 文件在加密前不会填充到 Session 的 size buckets；接收方接受精确大小的
  附件，因此只损失 size-obfuscation 的好处。
- service 节点的 TLS 验证被有意禁用：它们使用 self-signed 证书并在协议
  层认证。
- `bootstrap.go` 中的 bootstrap 列表是 snapshot：随节点 churn 而过时，但
  没有成本，因为每次运行都会从网络刷新 pool，仅在缓存和 seed 都无效时
  才 fallback 到该列表。
- 基于协议描述、Python 参考和 `session-foundation/session-desktop` 构建；
  文本和文件消息已在此环境中与实时网络（有代理和无代理）交换过。