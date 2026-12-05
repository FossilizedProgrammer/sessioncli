package session

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Network parameters verified against the live Session network.
var SeedNodes = []string{
	"https://seed1.getsession.org:4443",
	"https://seed2.getsession.org:4443",
	"https://seed3.getsession.org:4443",
}

const (
	DefaultNamespace = 0
	DefaultTTLMS     = 14 * 24 * 60 * 60 * 1000 // 14 days
	TypingTTLMS      = 20 * 1000

	attempts = 5
	poolTTLS = 2 * time.Hour
	// onionPostTimeout bounds a single onion round trip. The pool churns
	// constantly, so a dead guard or target must fail fast enough that the
	// retries above still finish quickly.
	onionPostTimeout = 10 * time.Second
	onionPath        = "/onion_req/v2"
	fileServer       = "filev2.getsession.org"
	// Session's file server X25519 public key (session-desktop's FileServerTarget).
	fileServerX25519PK = "09324794aa9c11948189762d198c618148e9136ac9582068180661208927ef34"
	lsrpcPath          = "/oxen/v4/lsrpc"
	fileEndpoint       = "/file"
)

// proxyFunc is the signature of http.Transport.Proxy.
type proxyFunc func(*http.Request) (*url.URL, error)

// noProxy forces a direct connection even when the environment asks for one.
var noProxy proxyFunc = func(*http.Request) (*url.URL, error) { return nil, nil }

// currentProxy is the upstream proxy every outbound request goes through. A
// Transport's Proxy field must not change once the client is in use, so
// SetProxy swaps this value instead and the closure below reads it per request.
var currentProxy atomic.Value // proxyFunc

// Session's storage-server TLS certificates are self-signed; node identity is
// established by the Ed25519/X25519 keys inside the protocol, not by the CA system.
//
// This one client carries everything: the seed-node bootstrap, every
// onion-routed post to a service node, and all file server traffic — so
// configuring its proxy covers the whole client.
// Dead service nodes are common (the pool churns constantly), so every stage
// of the connection has its own deadline instead of letting one blackholed
// node hold a request for the full client timeout.
const (
	dialTimeout           = 10 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 20 * time.Second
)

var httpClient = &http.Client{
	Timeout: 60 * time.Second, // ceiling for large uploads, not the norm
	Transport: &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost:   4,
		DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		Proxy: func(req *http.Request) (*url.URL, error) {
			return currentProxy.Load().(proxyFunc)(req)
		},
	},
}

func init() {
	// Match Go's default transport: HTTPS_PROXY / ALL_PROXY / HTTP_PROXY.
	currentProxy.Store(proxyFunc(http.ProxyFromEnvironment))
}

// SetProxy sends every request this package makes through raw, the upstream
// proxy. Accepted values:
//
//	"" or "direct"    direct connection, ignoring the environment
//	"env"             HTTPS_PROXY / ALL_PROXY / HTTP_PROXY from the environment
//	http://host:port  HTTP proxy; user:pass@ is sent as Proxy-Authorization
//	https://host:port HTTP proxy reached over TLS
//	socks5://host:port SOCKS5 proxy (socks5h is equivalent in Go)
//
// The proxy is only the transport Session traffic leaves the machine through;
// the protocol's own onion routing still applies on top of it.
func SetProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	var next proxyFunc
	switch {
	case raw == "", strings.EqualFold(raw, "direct"):
		next = noProxy
	case strings.EqualFold(raw, "env"):
		next = http.ProxyFromEnvironment
	default:
		proxyURL, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("bad proxy %q: %v", raw, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5", "socks5h":
		case "":
			return fmt.Errorf("bad proxy %q: missing scheme, try http://%s", raw, raw)
		default:
			if !strings.Contains(raw, "://") {
				return fmt.Errorf("bad proxy %q: missing scheme, try http://%s or socks5://%s", raw, raw, raw)
			}
			return fmt.Errorf("bad proxy %q: unsupported scheme %q (want http, https, socks5 or socks5h)",
				raw, proxyURL.Scheme)
		}
		if proxyURL.Host == "" {
			return fmt.Errorf("bad proxy %q: missing host", raw)
		}
		next = http.ProxyURL(proxyURL)
	}
	currentProxy.Store(next)
	return nil
}

func httpPost(url string, body []byte, contentType string) ([]byte, error) {
	return httpPostCtx(context.Background(), url, body, contentType)
}

// httpPostCtx is httpPost with an overall deadline. Seed and file-server
// calls use the client's own timeout; onion round trips pass a short one so a
// single dead node cannot eat the whole retry budget.
func httpPostCtx(ctx context.Context, url string, body []byte, contentType string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return data, fmt.Errorf("POST %s returned HTTP %d: %s", url, resp.StatusCode, truncateString(string(data), 200))
	}
	return data, nil
}

func truncateString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	*f = flexInt(n)
	return nil
}

type seedNodeState struct {
	PublicIP      string  `json:"public_ip"`
	StoragePort   flexInt `json:"storage_port"`
	PubkeyX25519  string  `json:"pubkey_x25519"`
	PubkeyEd25519 string  `json:"pubkey_ed25519"`
}

type seedResponse struct {
	Result struct {
		ServiceNodeStates []seedNodeState `json:"service_node_states"`
	} `json:"result"`
}

// FetchSnodePool bootstraps a pool of live service nodes from a random seed
// node (plain, non-onion JSON-RPC — bootstrap only). GetSnodePool wraps this:
// it prefers the on-disk cache and a consensus from the service nodes first,
// because seed domains are what DNS blocking usually hits.
func FetchSnodePool() ([]SnodeInfo, error) {
	seeds := append([]string(nil), SeedNodes...)
	mrand.Shuffle(len(seeds), func(i, j int) { seeds[i], seeds[j] = seeds[j], seeds[i] })

	requestBody, _ := json.Marshal(map[string]any{
		"method": "get_n_service_nodes",
		"params": map[string]any{
			"active_only": true,
			"fields": map[string]bool{
				"public_ip":      true,
				"storage_port":   true,
				"pubkey_x25519":  true,
				"pubkey_ed25519": true,
			},
		},
	})

	var lastErr error
	for _, seedURL := range seeds {
		raw, err := httpPost(seedURL+"/json_rpc", requestBody, "application/json")
		if err != nil {
			lastErr = err
			continue
		}
		var resp seedResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			lastErr = fmt.Errorf("bad seed node response: %w", err)
			continue
		}
		var pool []SnodeInfo
		for _, n := range resp.Result.ServiceNodeStates {
			if n.PublicIP == "" || n.PublicIP == "0.0.0.0" || n.PubkeyX25519 == "" {
				continue
			}
			pool = append(pool, SnodeInfo{
				IP:           n.PublicIP,
				Port:         int(n.StoragePort),
				X25519PKHex:  n.PubkeyX25519,
				Ed25519PKHex: n.PubkeyEd25519,
			})
		}
		if len(pool) > 0 {
			return pool, nil
		}
		lastErr = errors.New("seed node returned no usable service nodes")
	}
	return nil, fmt.Errorf("could not reach any seed node: %v\n"+
		"(if this network blocks Session, pass -proxy http://host:port or socks5://host:port; "+
		"without -proxy the client always connects directly)", lastErr)
}

func sameSnode(a, b SnodeInfo) bool {
	return a.IP == b.IP && a.Port == b.Port && a.Ed25519PKHex == b.Ed25519PKHex
}

// pickPath picks a 2-hop relay path (guard + 1 relay), never reusing the
// destination node.
func pickPath(pool []SnodeInfo, exclude *SnodeInfo) (SnodeInfo, SnodeInfo, error) {
	candidates := make([]SnodeInfo, 0, len(pool))
	for _, n := range pool {
		if exclude != nil && sameSnode(n, *exclude) {
			continue
		}
		candidates = append(candidates, n)
	}
	if len(candidates) < 2 {
		return SnodeInfo{}, SnodeInfo{}, errors.New("service node pool too small to route through")
	}
	mrand.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })
	return candidates[0], candidates[1], nil
}

func postToGuard(guard SnodeInfo, payload []byte) ([]byte, error) {
	return postToGuardWithin(guard, payload, onionPostTimeout)
}

// postToGuardWithin posts an onion request to the guard with a deadline.
// RPCs use the short onionPostTimeout; file uploads get the full client
// timeout because they move real data.
func postToGuardWithin(guard SnodeInfo, payload []byte, within time.Duration) ([]byte, error) {
	url := fmt.Sprintf("https://%s:%d%s", guard.IP, guard.Port, onionPath)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	return httpPostCtx(ctx, url, payload, "application/octet-stream")
}

// OnionRPC onion-routes a JSON-RPC call to a service node and returns its result.
func OnionRPC(pool []SnodeInfo, rpcBody map[string]any, swarm []SnodeInfo) (map[string]any, error) {
	bodyBytes, err := json.Marshal(rpcBody)
	if err != nil {
		return nil, err
	}
	method, _ := rpcBody["method"].(string)

	var lastErr error
	for i := 0; i < attempts; i++ {
		targets := swarm
		if len(targets) == 0 {
			targets = pool
		}
		if len(targets) == 0 {
			return nil, errors.New("empty service node pool")
		}
		target := targets[mrand.Intn(len(targets))]
		guard, relay, err := pickPath(pool, &target)
		if err != nil {
			return nil, err
		}

		payload, responseSecret, err := buildOnionRequest([]SnodeInfo{guard, relay}, target, bodyBytes)
		if err != nil {
			lastErr = err
			continue
		}
		raw, err := postToGuard(guard, payload)
		if err != nil {
			lastErr = err
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			lastErr = fmt.Errorf("snode response was not base64: %w", err)
			continue
		}
		plaintext, err := DecryptResponse(responseSecret, decoded)
		if err != nil {
			lastErr = err
			continue
		}
		result, err := unwrapSnodeResponse(plaintext)
		if err != nil {
			lastErr = err
			continue
		}
		return result, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no attempt was made")
	}
	return nil, fmt.Errorf("%s failed after %d attempts: %w", method, attempts, lastErr)
}

func unwrapSnodeResponse(plaintext []byte) (map[string]any, error) {
	var envelope struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(plaintext, &envelope); err != nil {
		return nil, fmt.Errorf("bad snode response envelope: %w", err)
	}
	if envelope.Status >= 400 {
		return nil, fmt.Errorf("snode returned status %d: %s", envelope.Status, truncateString(string(plaintext), 200))
	}

	body := envelope.Body
	var bodyString string
	if err := json.Unmarshal(body, &bodyString); err == nil {
		body = []byte(bodyString)
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("bad snode RPC result: %w", err)
	}
	return result, nil
}

// GetSwarm looks up the service nodes responsible for a Session ID.
func GetSwarm(pool []SnodeInfo, sessionIDHex string) ([]SnodeInfo, error) {
	result, err := OnionRPC(pool, map[string]any{
		"method": "get_swarm",
		"params": map[string]any{"pubkey": sessionIDHex},
	}, nil)
	if err != nil {
		return nil, err
	}
	snodes, _ := result["snodes"].([]any)
	var swarm []SnodeInfo
	for _, item := range snodes {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ip, _ := m["ip"].(string)
		if ip == "" || ip == "0.0.0.0" {
			continue
		}
		port := int(toInt(m["port"]))
		x, _ := m["pubkey_x25519"].(string)
		e, _ := m["pubkey_ed25519"].(string)
		swarm = append(swarm, SnodeInfo{IP: ip, Port: port, X25519PKHex: x, Ed25519PKHex: e})
	}
	return swarm, nil
}

// StoreMessage onion-routes a store call to a random node in the recipient's swarm.
func StoreMessage(pool, swarm []SnodeInfo, sessionIDHex string, envelopeBytes []byte, ttlMS, namespace int) (map[string]any, error) {
	params := map[string]any{
		"pubkey":    sessionIDHex,
		"ttl":       ttlMS,
		"timestamp": NowMS(),
		"data":      base64.StdEncoding.EncodeToString(envelopeBytes),
		"namespace": namespace,
	}
	return OnionRPC(pool, map[string]any{"method": "store", "params": params}, swarm)
}

// postToFileServer onion-routes an HTTP request to Session's file server using
// the V4 (bencode-ish) framing non-snode destinations need.
func postToFileServer(pool []SnodeInfo, method, endpoint string, body []byte, headers map[string]string) (map[string]any, []byte, error) {
	requestBytes := EncodeV4Request(endpoint, method, headers, body)

	var lastErr error
	for i := 0; i < attempts; i++ {
		guard, relay, err := pickPath(pool, nil)
		if err != nil {
			return nil, nil, err
		}
		payload, responseSecret, err := buildOnionRequestToHost(
			[]SnodeInfo{guard, relay}, fileServerX25519PK, fileServer, lsrpcPath,
			requestBytes, "http", 80,
		)
		if err != nil {
			lastErr = err
			continue
		}
		raw, err := postToGuardWithin(guard, payload, 60*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		plaintext, err := DecryptResponse(responseSecret, raw)
		if err != nil {
			lastErr = err
			continue
		}
		metadata, responseBody, err := DecodeV4Response(plaintext)
		if err != nil {
			lastErr = err
			continue
		}
		status := int(toInt(metadata["code"]))
		if status != 0 && (status < 200 || status >= 300) {
			lastErr = fmt.Errorf("file server returned status %d", status)
			continue
		}
		return metadata, responseBody, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no attempt was made")
	}
	return nil, nil, fmt.Errorf("file server %s %s failed after %d attempts: %w", method, endpoint, attempts, lastErr)
}

func toInt(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}
