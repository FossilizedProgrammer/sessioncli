// Command sessioncli is a command-line Session messenger client that can send
// and receive text messages and files.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sessioncli/internal/session"
)

// globalProxy holds -proxy when it appears before the subcommand, e.g.
// "sessioncli -proxy socks5://127.0.0.1:9050 receive".
var globalProxy string

// proxyFlagUsage: a proxy is only ever used when this flag is given. Without
// it the client connects directly, whatever the config or environment says.
const proxyFlagUsage = "upstream proxy (none by default): http://host:port, socks5://host:port, \"env\", or \"direct\""

// parseGlobalFlags consumes flags that may precede the subcommand and returns
// the remaining arguments. flag stops at the first non-flag argument, so a
// normal "sessioncli send ..." invocation is left untouched.
func parseGlobalFlags(args []string) []string {
	fs := flag.NewFlagSet("sessioncli", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = usage
	proxy := fs.String("proxy", "", proxyFlagUsage)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		os.Exit(2)
	}
	globalProxy = *proxy
	return fs.Args()
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	args := parseGlobalFlags(os.Args[1:])
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "init":
		runInit(args)
	case "id":
		runID(args)
	case "send":
		runSend(args)
	case "send-file":
		runSendFile(args)
	case "receive":
		runReceive(args)
	case "download":
		runDownload(args)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`sessioncli — command-line Session messenger (text + files)

Usage:
  sessioncli init [-save]                    generate a new 13-word recovery phrase
  sessioncli id                              print your own Session ID
  sessioncli send -to 05... "hello"          send a text message
  sessioncli send-file -to 05... FILE        send a file
  sessioncli receive                         fetch and decrypt waiting messages
  sessioncli download -url URL -key HEX -digest HEX -o FILE

The recovery phrase is read from -mnemonic, $SESSION_MNEMONIC, or
~/.config/sessioncli/config.json (key "mnemonic"). Run "init -save" once.

Upstream proxy (covers seed nodes, service nodes and the file server):
  sessioncli -proxy socks5://127.0.0.1:9050 receive
  sessioncli receive -proxy http://user:pass@10.0.0.1:3128
  Without -proxy no proxy is used at all — the config file and the
  HTTPS_PROXY/ALL_PROXY/HTTP_PROXY environment are ignored on purpose, so a
  plain command talks straight to the network. "env" as the value of -proxy
  opts back into those environment variables.

Useful flags:
  send        -expire SECONDS  -after-read  -proxy URL
  send-file   -caption TEXT  -type MIME  -voice  -expire SECONDS  -after-read  -proxy URL
  receive     -max N  -json  -from-start  -no-checkpoint  -download-dir DIR  -proxy URL
  download    -url URL  -key HEX  -digest HEX  -o FILE  -proxy URL
`)
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}

// config holds the account settings. There is deliberately no proxy field:
// the proxy is only ever taken from the -proxy flag, so a plain command never
// reaches for one.
type config struct {
	Mnemonic string            `json:"mnemonic"`
	LastHash map[string]string `json:"last_hash,omitempty"`
}

func configPath() string {
	if p := os.Getenv("SESSIONCTL_CONFIG"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "sessioncli", "config.json")
}

// poolCachePath is where the service-node pool is persisted between runs, so
// a later command does not need a seed node to start. It sits next to
// config.json and is overridden by $SESSIONCTL_CONFIG's directory.
func poolCachePath() string {
	if p := os.Getenv("SESSIONCTL_POOL_CACHE"); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(configPath()), "snode_pool.json")
}

func init() {
	session.PoolCachePath = poolCachePath()
}

func loadConfig() (*config, error) {
	cfg := &config{LastHash: map[string]string{}}
	data, err := os.ReadFile(configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", configPath(), err)
	}
	if cfg.LastHash == nil {
		cfg.LastHash = map[string]string{}
	}
	return cfg, nil
}

func saveConfig(cfg *config) error {
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// resolveProxy picks the upstream proxy: the subcommand's -proxy, then -proxy
// before the subcommand, and otherwise nothing at all. An empty result means
// a direct connection — no config key and no environment variable can turn a
// proxy on behind the user's back. Passing "env" as the flag's value is the
// explicit way to follow HTTPS_PROXY/ALL_PROXY/HTTP_PROXY again.
func resolveProxy(cmdProxy string) string {
	if cmdProxy != "" {
		return cmdProxy
	}
	if globalProxy != "" {
		return globalProxy
	}
	return ""
}

func newClient(mnemonicFlag, proxyFlag string) (*session.Client, *config) {
	cfg, err := loadConfig()
	if err != nil {
		fatal("%v", err)
	}
	if err := session.SetProxy(resolveProxy(proxyFlag)); err != nil {
		fatal("%v", err)
	}
	mnemonic := mnemonicFlag
	if mnemonic == "" {
		mnemonic = os.Getenv("SESSION_MNEMONIC")
	}
	if mnemonic == "" {
		mnemonic = cfg.Mnemonic
	}
	if mnemonic == "" {
		fatal("no recovery phrase: pass -mnemonic, set SESSION_MNEMONIC, or run \"sessioncli init -save\" (config: %s)", configPath())
	}
	kp, err := session.FromMnemonic(mnemonic)
	if err != nil {
		fatal("invalid recovery phrase: %v", err)
	}
	return session.NewClient(kp), cfg
}

func runInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	save := fs.Bool("save", false, "write the phrase into "+configPath())
	fs.Parse(args)

	seed := make([]byte, 16)
	if _, err := rand.Read(seed); err != nil {
		fatal("could not generate a seed: %v", err)
	}
	phrase, err := session.EncodeMnemonic(seed)
	if err != nil {
		fatal("%v", err)
	}
	kp, err := session.FromSeed(seed)
	if err != nil {
		fatal("%v", err)
	}

	if *save {
		cfg, err := loadConfig()
		if err != nil {
			fatal("%v", err)
		}
		cfg.Mnemonic = phrase
		if err := saveConfig(cfg); err != nil {
			fatal("could not save the config: %v", err)
		}
	}

	fmt.Printf("%s\nyour Session ID: %s\n", phrase, kp.SessionID)
	if *save {
		fmt.Printf("saved to %s\n", configPath())
	} else {
		fmt.Printf("(save this phrase; run \"sessioncli init -save\" next time to persist it)\n")
	}
}

func runID(args []string) {
	fs := flag.NewFlagSet("id", flag.ExitOnError)
	mnemonicFlag := fs.String("mnemonic", "", "13-word recovery phrase")
	fs.Parse(args)
	client, _ := newClient(*mnemonicFlag, "")
	fmt.Println(client.SessionID())
}

func runSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "recipient Session ID")
	expire := fs.Int("expire", 0, "disappearing-message timer in seconds")
	afterRead := fs.Bool("after-read", false, "delete after read instead of after send")
	mnemonicFlag := fs.String("mnemonic", "", "13-word recovery phrase")
	proxyFlag := fs.String("proxy", "", proxyFlagUsage)
	asJSON := fs.Bool("json", false, "print the storage server's raw response as JSON")
	fs.Parse(args)

	rest := fs.Args()
	recipient := *to
	if recipient == "" && len(rest) > 0 {
		recipient, rest = rest[0], rest[1:]
	}
	if recipient == "" {
		fatal("missing recipient Session ID (-to)")
	}
	text := strings.Join(rest, " ")
	if text == "" {
		fatal("missing message text")
	}

	client, _ := newClient(*mnemonicFlag, *proxyFlag)
	response, err := client.Send(recipient, text, *expire, *afterRead)
	if err != nil {
		fatal("%v", err)
	}
	if *asJSON {
		printJSON(response)
		return
	}
	hash, _ := response["hash"].(string)
	fmt.Printf("sent to %s\nmessage id: %s\n", recipient, hash)
}

func runSendFile(args []string) {
	fs := flag.NewFlagSet("send-file", flag.ExitOnError)
	to := fs.String("to", "", "recipient Session ID")
	caption := fs.String("caption", "", "caption text sent as the message body")
	contentType := fs.String("type", "", "MIME type (default: guessed from the extension)")
	voice := fs.Bool("voice", false, "send as a voice message")
	expire := fs.Int("expire", 0, "disappearing-message timer in seconds")
	afterRead := fs.Bool("after-read", false, "delete after read instead of after send")
	mnemonicFlag := fs.String("mnemonic", "", "13-word recovery phrase")
	proxyFlag := fs.String("proxy", "", proxyFlagUsage)
	asJSON := fs.Bool("json", false, "print the storage server's raw response as JSON")
	fs.Parse(args)

	rest := fs.Args()
	recipient := *to
	if recipient == "" && len(rest) > 0 {
		recipient, rest = rest[0], rest[1:]
	}
	if recipient == "" {
		fatal("missing recipient Session ID (-to)")
	}
	if len(rest) == 0 {
		fatal("missing file path")
	}
	path := rest[0]

	data, err := os.ReadFile(path)
	if err != nil {
		fatal("%v", err)
	}
	fileName := filepath.Base(path)
	ct := *contentType
	if ct == "" {
		ct = mime.TypeByExtension(filepath.Ext(path))
	}
	if ct == "" {
		ct = "application/octet-stream"
	}

	client, _ := newClient(*mnemonicFlag, *proxyFlag)
	response, uploaded, err := client.SendAttachment(recipient, data, ct, fileName, *caption, *voice, *expire, *afterRead)
	if err != nil {
		fatal("%v", err)
	}
	if *asJSON {
		printJSON(response)
		return
	}
	hash, _ := response["hash"].(string)
	fmt.Printf("sent %s (%d bytes) to %s\nfile url: %s\nmessage id: %s\n",
		fileName, len(data), recipient, uploaded.URL, hash)
}

func runReceive(args []string) {
	fs := flag.NewFlagSet("receive", flag.ExitOnError)
	maxMessages := fs.Int("max", 0, "stop after about this many messages (0 = everything)")
	asJSON := fs.Bool("json", false, "print the messages as JSON")
	downloadDir := fs.String("download-dir", "", "save incoming attachments into this directory")
	fromStart := fs.Bool("from-start", false, "ignore the saved checkpoint and fetch everything")
	noCheckpoint := fs.Bool("no-checkpoint", false, "do not save a resume checkpoint")
	mnemonicFlag := fs.String("mnemonic", "", "13-word recovery phrase")
	proxyFlag := fs.String("proxy", "", proxyFlagUsage)
	fs.Parse(args)

	client, cfg := newClient(*mnemonicFlag, *proxyFlag)
	lastHash := cfg.LastHash[client.SessionID()]
	if *fromStart {
		lastHash = ""
	}

	messages, nextHash, err := client.Receive(lastHash, *maxMessages)
	if err != nil {
		fatal("%v", err)
	}

	if *asJSON {
		printJSON(messages)
	} else if len(messages) == 0 {
		fmt.Println("no new messages")
	} else {
		for _, msg := range messages {
			printMessage(msg)
			if *downloadDir == "" {
				continue
			}
			saveAttachments(client, msg, *downloadDir)
		}
	}

	if !*noCheckpoint && nextHash != "" && nextHash != lastHash {
		cfg.LastHash[client.SessionID()] = nextHash
		if err := saveConfig(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not save the checkpoint: %v\n", err)
		}
	}
}

func printMessage(msg session.Message) {
	ts := time.UnixMilli(msg.Timestamp).Local().Format("2006-01-02 15:04:05")
	switch msg.Type {
	case "message":
		if msg.Body != "" {
			fmt.Printf("[%s] %s: %s\n", ts, msg.SenderSessionID, msg.Body)
		} else {
			fmt.Printf("[%s] %s: (no text)\n", ts, msg.SenderSessionID)
		}
	case "typing":
		verb := "stopped typing"
		if msg.Typing != nil && *msg.Typing {
			verb = "is typing"
		}
		fmt.Printf("[%s] %s %s\n", ts, msg.SenderSessionID, verb)
		return
	case "read_receipt":
		fmt.Printf("[%s] %s read %d of your messages\n", ts, msg.SenderSessionID, len(msg.ReadTimestamps))
		return
	case "timer_update":
		timer := "off"
		if msg.ExpireSeconds != nil {
			timer = fmt.Sprintf("%ds", *msg.ExpireSeconds)
		}
		fmt.Printf("[%s] %s changed the disappearing-message timer to %s\n", ts, msg.SenderSessionID, timer)
	default:
		fmt.Printf("[%s] %s: (unsupported message type)\n", ts, msg.SenderSessionID)
		return
	}

	for _, att := range msg.Attachments {
		kind := att.ContentType
		if kind == "" {
			kind = "unknown type"
		}
		name := att.FileName
		if name == "" {
			name = "attachment"
		}
		extra := ""
		if att.VoiceMessage {
			extra = ", voice message"
		}
		fmt.Printf("    attachment: %s (%s, %d bytes%s)\n", name, kind, att.Size, extra)
		if att.Caption != "" {
			fmt.Printf("    caption: %s\n", att.Caption)
		}
	}
}

func saveAttachments(client *session.Client, msg session.Message, dir string) {
	if len(msg.Attachments) == 0 {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not create %s: %v\n", dir, err)
		return
	}
	for _, att := range msg.Attachments {
		if att.URL == "" || len(att.Key) == 0 || len(att.Digest) == 0 {
			continue
		}
		data, err := client.DownloadAttachment(att)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not download an attachment: %v\n", err)
			continue
		}
		name := filepath.Base(att.FileName)
		if name == "" || name == "." || name == "/" {
			name = "attachment"
		}
		target := uniquePath(dir, name)
		if err := os.WriteFile(target, data, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not write %s: %v\n", target, err)
			continue
		}
		fmt.Printf("    saved to %s\n", target)
	}
}

func uniquePath(dir, name string) string {
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return path
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 2; ; i++ {
		candidate := filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, ext))
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
}

func runDownload(args []string) {
	fs := flag.NewFlagSet("download", flag.ExitOnError)
	url := fs.String("url", "", "attachment URL from a received message")
	key := fs.String("key", "", "attachment key, hex")
	digest := fs.String("digest", "", "attachment digest, hex")
	out := fs.String("o", "", "output file (default: the file id from the URL)")
	mnemonicFlag := fs.String("mnemonic", "", "13-word recovery phrase")
	proxyFlag := fs.String("proxy", "", proxyFlagUsage)
	fs.Parse(args)

	if *url == "" || *key == "" || *digest == "" {
		fatal("download needs -url, -key and -digest")
	}
	keyBytes, err := hex.DecodeString(*key)
	if err != nil {
		fatal("bad -key: %v", err)
	}
	digestBytes, err := hex.DecodeString(*digest)
	if err != nil {
		fatal("bad -digest: %v", err)
	}

	client, _ := newClient(*mnemonicFlag, *proxyFlag)
	pool, err := session.GetSnodePool()
	if err != nil {
		fatal("%v", err)
	}
	_ = client
	data, err := session.DownloadAttachment(pool, *url, keyBytes, digestBytes)
	if err != nil {
		fatal("%v", err)
	}

	target := *out
	if target == "" {
		trimmed := strings.TrimSuffix(*url, "/")
		target = trimmed[strings.LastIndex(trimmed, "/")+1:]
		if target == "" {
			target = "attachment"
		}
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		fatal("%v", err)
	}
	fmt.Printf("saved %d bytes to %s\n", len(data), target)
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fatal("%v", err)
	}
}
