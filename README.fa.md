# sessioncli

یک کلاینت خط فرمان Go برای [Session](https://getsession.org)، که پروتکل
استفاده‌شده توسط `session-foundation/session-desktop` را پیاده‌سازی می‌کند:
عبارت بازیابی ۱۳ کلمه‌ای → کلیدهای Ed25519/X25519 → ذخیره‌سازی swarm با
مسیریابی onion، به‌علاوه پیام‌های متنی و فایلی.

پورت‌شده از پیاده‌سازی مرجع پایتون
[`PranThow/pysession-client`](https://github.com/PranThow/pysession-client)،
که فرمت wire را در برابر منابع واقعی Session مستند می‌کند.

زبان‌های دیگر: [English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · [中文](README.zh.md)

## ساخت

```sh
go build -o sessioncli .
```

## استفاده

```sh
./sessioncli init -save            # حساب جدید؛ عبارت ۱۳ کلمه‌ای و Session ID را چاپ می‌کند
./sessioncli id                    # Session ID شما
./sessioncli send -to 05abc... "hello"
./sessioncli send-file -to 05abc... ./photo.jpg -caption "look"
./sessioncli receive -download-dir ./inbox
```

عبارت بازیابی از `-mnemonic`، `$SESSION_MNEMONIC`، یا
`~/.config/sessioncli/config.json` (مسیر را با `$SESSIONCTL_CONFIG` تغییر دهید)
خوانده می‌شود. `receive` یک checkpoint مخصوص حساب را در config ذخیره می‌کند
تا اجرای بعدی فقط پیام‌های جدیدتر را بگیرد؛ برای دریافت همه، `-from-start`
را بدهید.

## پروکسی

همه چیزی که کلاینت ارسال می‌کند — bootstrap گره‌های seed، پست‌های onion-routed
به گره‌های service، و آپلود/دانلود سرور فایل — می‌تواند از یک پروکسی upstream
خارج شود، اما **فقط وقتی که خودتان درخواست کنید**. بدون پرچم `-proxy` کلاینت
مستقیماً وصل می‌شود و فایل config و محیط `HTTPS_PROXY` / `ALL_PROXY` /
`HTTP_PROXY` را نادیده می‌گیرد، پس یک دستور ساده دقیقاً مثل کلاینت‌های رسمی
رفتار می‌کند.

منبع پروکسی، به ترتیب:

1. `-proxy` روی زیردستور: `sessioncli receive -proxy ...`
2. `-proxy` قبل از زیردستور: `sessioncli -proxy ... receive`
3. هیچ — اتصال مستقیم

| مقدار | معنا |
|---|---|
| `http://host:port` | پروکسی HTTP (CONNECT); `user:pass@` به‌عنوان Proxy-Authorization ارسال می‌شود |
| `https://host:port` | پروکسی HTTP از طریق TLS |
| `socks5://host:port` | پروکسی SOCKS5 (`socks5h` معادل است) |
| `env` | بازگشت به `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` — فقط از طریق این پرچم |
| `direct` | بدون پروکسی، حتی اگر محیط یکی داشته باشد |

```sh
./sessioncli -proxy socks5://127.0.0.1:9050 receive            # مثلاً Tor
./sessioncli send -to 05abc... -proxy http://user:pass@10.0.0.1:3128 "hello"
./sessioncli receive                                           # مستقیم، بدون پروکسی
```

پروکسی لازم نیست: مثل کلاینت‌های رسمی، sessioncli معمولاً مستقیماً با گره‌های
service حرف می‌زند و گره‌های seed فقط fallback هستند (زیر را ببینید). وقتی
پروکسی استفاده می‌شود فقط حمل‌ونقل است — مسیریابی onion خود Session همچنان
روی آن انجام می‌شود.

## مخزن گره‌های service

کلاینت قبل از مسیریابی هر چیزی به فهرست گره‌های service نیاز دارد. آن را به
همان ترتیب کلاینت‌های رسمی می‌خواهد:

1. **کش روی دیسک** — دایرکتوری `$SESSIONCTL_CONFIG` (یا
   `~/.config/sessioncli/`)، فایل `snode_pool.json`. تا ۲ ساعت تازه می‌ماند،
   پس یک اجرای گرم هیچ ترافیک bootstrap شبکه‌ای ندارد.
2. **خود گره‌های service** — یک فراخوانی `batch`/`oxend_request`/
   `get_service_nodes` مستقیماً به ۸ گره شناخته‌شده، نگه‌داشتن اولین پاسخی که
   حداقل ۲۴ گره فهرست کند. بدون seed.
3. **یک گره seed** — `seed1-3.getsession.org:4443`، با certificate pinهایی که
   کلاینت دسکتاپ دارد. فقط اگر مراحل ۱–۲ چیزی ندهند لازم است.
4. **فهرست bootstrap داخلی** — مجموعه‌ای last-resort از آدرس‌های گره service
   کامپایل‌شده در باینری، وقتی هیچ کشی نیست *و* دامنه‌های seed دسترسی ندارند.

مرحله ۴ به این دلیل وجود دارد که شبکه‌هایی که Session را بلاک می‌کنند معمولاً
DNS برای `*.getsession.org` را مسموم می‌کنند (همه نام‌ها به یک آدرس blackhole
resolve می‌شوند) در حالی که خود گره‌های service قابل دسترسی‌اند — دقیقاً
وضعیتی که کلاینت‌های رسمی، با نگه‌داشتن یک pool در پایگاه داده از یک اجرای
قبلی، کار می‌کنند و یک کلاینت تازه نمی‌کند. هر منبعی پاسخ دهد، pool در
`snode_pool.json` نوشته می‌شود، پس فهرست bootstrap فقط یک بار لازم است.

## چگونه کار می‌کند

| بخش | کار آن |
|---|---|
| `internal/session/mnemonic.go` | عبارت ۱۳ کلمه‌ای ↔ seed ۱۶ بایتی (CRC32 checksum، فهرست ۱۶۲۶ کلمه‌ای) |
| `internal/session/keys.go` | seed → Ed25519 → X25519 → Session ID با پیشوند `05` |
| `internal/session/protowire.go` | کدگذار/کدگشای حداقلی protobuf wire |
| `internal/session/envelope.go` | pad → sign → `crypto_box_seal` → envelope wrap |
| `internal/session/onion.go` | onion nesting هر hop با X25519 + AES-256-GCM |
| `internal/session/network.go` | `get_swarm`/`store`/`retrieve` onion-routed، bootstrap گره seed، پروکسی upstream (`SetProxy`)، سرور فایل |
| `internal/session/snodepool.go` | pool از cache → consensus گره‌های service → seed، با deadline هر مرحله |
| `internal/session/poolcache.go` | کش on-disk اتمی pool (`snode_pool.json`) |
| `internal/session/bootstrap.go` | آدرس‌های last-resort گره service برای اولین اجرا پشت DNS poisoning |
| `internal/session/attachments.go` | پیوست‌های AES-256-CBC + HMAC-SHA256، `AttachmentPointer` |
| `internal/session/retrieve.go` | `retrieve` امضاشده، رمزگشایی envelope |
| `internal/session/client.go` | send/receive سطح بالا با cacheهای pool و swarm |

## محدودیت‌ها

- فقط پیام‌های متنی و فایلی (بدون گروه، تماس، یا config sync).
- فایل‌ها قبل از رمزنگاری به bucketهای اندازه Session pad نمی‌شوند؛ receivers
  پیوست‌های اندازه دقیق را می‌پذیرند، پس فقط مزیت size-obfuscation از دست
  می‌رود.
- تأیید TLS عمداً برای گره‌های service غیرفعال است: آن‌ها از گواهی‌های
  self-signed استفاده می‌کنند و در لایه پروتکل احراز هویت می‌شوند.
- فهرست bootstrap در `bootstrap.go` یک snapshot است: با churn گره‌ها کهنه می‌شود،
  که هزینه‌ای ندارد چون هر اجرا pool را از شبکه refresh می‌کند و فقط وقتی
  هیچ کش و هیچ seed کار نکند به فهرست fallback می‌کند.
- ساخته‌شده از توضیح پروتکل، مرجع پایتون، و
  `session-foundation/session-desktop`؛ پیام‌های متنی و فایلی با شبکه زنده از
  این محیط، با و بدون پروکسی، تبادل شده‌اند.