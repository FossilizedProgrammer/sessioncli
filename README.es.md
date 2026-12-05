# sessioncli

Un cliente de línea de comandos en Go para [Session](https://getsession.org) que
implementa el protocolo usado por `session-foundation/session-desktop`: frase de
recuperación de 13 palabras → claves Ed25519/X25519 → almacenamiento swarm con
enrutamiento onion, además de mensajes de texto y archivos.

Portado de la implementación de referencia en Python
[`PranThow/pysession-client`](https://github.com/PranThow/pysession-client),
que documenta el formato wire frente a las fuentes reales de Session.

Otros idiomas: [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · [中文](README.zh.md)

## Compilación

```sh
go build -o sessioncli .
```

## Uso

```sh
./sessioncli init -save            # cuenta nueva; imprime la frase de 13 palabras y el Session ID
./sessioncli id                    # tu Session ID
./sessioncli send -to 05abc... "hello"
./sessioncli send-file -to 05abc... ./photo.jpg -caption "look"
./sessioncli receive -download-dir ./inbox
```

La frase de recuperación se lee de `-mnemonic`, `$SESSION_MNEMONIC` o
`~/.config/sessioncli/config.json` (sobrescribe la ruta con `$SESSIONCTL_CONFIG`).
`receive` recuerda un checkpoint por cuenta en ese config para que la siguiente
ejecución solo obtenga mensajes más nuevos; pasa `-from-start` para drenar todo.

## Proxy

Todo lo que envía el cliente — el bootstrap de nodos seed, los posts
onion-routed a los nodos de servicio y la subida/descarga del servidor de
archivos — puede salir por un proxy upstream, pero **solo cuando lo pidas**.
Sin el flag `-proxy` el cliente se conecta directamente e ignora el archivo de
config y el entorno `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY`, así que un
comando simple se comporta exactamente como los clientes oficiales.

De dónde sale el proxy, en orden:

1. `-proxy` en el subcomando: `sessioncli receive -proxy ...`
2. `-proxy` antes del subcomando: `sessioncli -proxy ... receive`
3. nada — conexión directa

| Valor | Significado |
|---|---|
| `http://host:port` | proxy HTTP (CONNECT); `user:pass@` se envía como Proxy-Authorization |
| `https://host:port` | proxy HTTP sobre TLS |
| `socks5://host:port` | proxy SOCKS5 (`socks5h` es equivalente) |
| `env` | volver a `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` — solo mediante este flag |
| `direct` | sin proxy, aunque el entorno tenga uno |

```sh
./sessioncli -proxy socks5://127.0.0.1:9050 receive            # p. ej. Tor
./sessioncli send -to 05abc... -proxy http://user:pass@10.0.0.1:3128 "hello"
./sessioncli receive                                           # directo, sin proxy
```

No se requiere proxy: como los clientes oficiales, sessioncli normalmente habla
directamente con los nodos de servicio, y los nodos seed son solo un fallback
(ver abajo). Cuando se usa un proxy es solo el transporte — el enrutamiento
onion propio de Session sigue ocurriendo encima.

## Pool de nodos de servicio

El cliente necesita la lista de nodos de servicio antes de enrutar nada. La
pide en el mismo orden que los clientes oficiales:

1. **Caché en disco** — directorio de `$SESSIONCTL_CONFIG` (o
   `~/.config/sessioncli/`), `snode_pool.json`. Fresca 2 horas, así que una
   ejecución en caliente no genera tráfico de bootstrap de red.
2. **Los propios nodos de servicio** — una llamada `batch`/`oxend_request`/
   `get_service_nodes` enviada directamente a 8 nodos ya conocidos, conservando
   la primera respuesta que liste al menos 24 nodos. Sin seed.
3. **Un nodo seed** — `seed1-3.getsession.org:4443`, con los certificate pins
   que envía el cliente de escritorio. Solo necesario si los pasos 1–2 no dan
   nada.
4. **La lista bootstrap integrada** — un conjunto last-resort de direcciones de
   nodos de servicio compilado en el binario, usado cuando no hay caché *y*
   los dominios seed son inalcanzables.

El paso 4 existe porque las redes que bloquean Session suelen envenenar el DNS
de `*.getsession.org` (todo nombre resuelve a una dirección blackhole) mientras
dejan los propios nodos de servicio accesibles — exactamente la situación en
que los clientes oficiales, que guardan un pool en su base de datos de una
ejecución anterior, siguen funcionando y un cliente nuevo no. Sea cual sea la
fuente que responda, el pool se escribe en `snode_pool.json`, así que la lista
bootstrap solo se necesita una vez.

## Cómo funciona

| Pieza | Qué hace |
|---|---|
| `internal/session/mnemonic.go` | frase de 13 palabras ↔ seed de 16 bytes (CRC32 checksum, lista de 1626 palabras) |
| `internal/session/keys.go` | seed → Ed25519 → X25519 → Session ID con prefijo `05` |
| `internal/session/protowire.go` | codificador/decodificador mínimo de protobuf wire |
| `internal/session/envelope.go` | pad → sign → `crypto_box_seal` → envelope wrap |
| `internal/session/onion.go` | onion nesting por hop: X25519 + AES-256-GCM |
| `internal/session/network.go` | `get_swarm`/`store`/`retrieve` onion-routed, bootstrap de nodos seed, proxy upstream (`SetProxy`), servidor de archivos |
| `internal/session/snodepool.go` | pool: caché → consenso de nodos de servicio → seed, con deadlines por etapa |
| `internal/session/poolcache.go` | caché on-disk atómica del pool (`snode_pool.json`) |
| `internal/session/bootstrap.go` | direcciones last-resort de nodos de servicio para una primera ejecución tras DNS poisoning |
| `internal/session/attachments.go` | adjuntos AES-256-CBC + HMAC-SHA256, `AttachmentPointer` |
| `internal/session/retrieve.go` | `retrieve` firmado, descifrado de envelope |
| `internal/session/client.go` | send/receive de alto nivel con cachés de pool y swarm |

## Limitaciones

- Solo mensajes de texto y archivos (sin grupos, llamadas ni sincronización de config).
- Los archivos no se rellenan a los size-buckets de Session antes del cifrado;
  los receivers aceptan adjuntos de tamaño exacto, así que solo se pierde el
  beneficio de size-obfuscation.
- La verificación TLS está desactivada a propósito para los nodos de servicio:
  usan certificados self-signed y se autentican a nivel de protocolo.
- La lista bootstrap en `bootstrap.go` es un snapshot: envejece a medida que
  los nodos cambian, lo cual no cuesta nada porque cada ejecución refresca el
  pool desde la red y solo recurre a la lista cuando no funcionaron ni la caché
  ni el seed.
- Construido a partir de la descripción del protocolo, la referencia Python y
  `session-foundation/session-desktop`; se han intercambiado mensajes de texto y
  archivos con la red en vivo desde este entorno, con y sin proxy.