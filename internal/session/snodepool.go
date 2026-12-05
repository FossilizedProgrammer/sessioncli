package session

import (
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"net"
	"strconv"
	"time"
)

// Constants mirrored from the official client's SnodePoolConstants:
// minSnodePoolCount is the smallest pool that can still build onion paths,
// requiredSnodesForAgreement is how many nodes a get_service_nodes answer
// must contain before we trust it as a consensus.
const (
	minSnodePoolCount          = 8
	requiredSnodesForAgreement = 24
	// how many known nodes we ask in one round before giving up on them
	snodePoolProbeCount = 8
)

// serviceNodesRequest is the batch envelope session-desktop sends to a
// service node to fetch the whole node list (GetServiceNodesSubRequest).
// It needs no signature and no onion path, so it can be sent straight to any
// node we already know.
func serviceNodesRequest() []byte {
	body, _ := json.Marshal(map[string]any{
		"method": "batch",
		"params": map[string]any{
			"requests": []any{
				map[string]any{
					"method": "oxend_request",
					"params": map[string]any{
						"endpoint": "get_service_nodes",
						"params": map[string]any{
							"active_only": true,
							"fields": map[string]bool{
								"public_ip":      true,
								"storage_port":   true,
								"pubkey_x25519":  true,
								"pubkey_ed25519": true,
							},
						},
					},
				},
			},
		},
	})
	return body
}

type snodeRPCResult struct {
	Code int             `json:"code"`
	Body json.RawMessage `json:"body"`
}

type snodeRPCResponse struct {
	Results []snodeRPCResult `json:"results"`
}

// parseServiceNodes unwraps one batch result: the body is either a JSON
// object or a JSON string holding that object.
func parseServiceNodes(raw json.RawMessage) ([]seedNodeState, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty body")
	}
	// A quoted body is the node list as a string, as oxend wraps it.
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		raw = []byte(asString)
	}
	var inner struct {
		Result struct {
			ServiceNodeStates []seedNodeState `json:"service_node_states"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &inner); err != nil {
		return nil, fmt.Errorf("decoding node list: %w", err)
	}
	return inner.Result.ServiceNodeStates, nil
}

func usableNodes(states []seedNodeState) []SnodeInfo {
	pool := make([]SnodeInfo, 0, len(states))
	for _, n := range states {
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
	return pool
}

// fetchPoolFromSnodes asks a handful of already-known service nodes for the
// current node list and keeps the first answer that looks like a consensus.
// This is how the official clients refresh without seed nodes, and it is the
// reason they keep working when the seed domains are DNS-blocked.
func fetchPoolFromSnodes(known []SnodeInfo) ([]SnodeInfo, error) {
	candidates := make([]SnodeInfo, 0, len(known))
	for _, n := range known {
		if n.IP == "" || n.IP == "0.0.0.0" || n.Port == 0 {
			continue
		}
		candidates = append(candidates, n)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no known service nodes to ask")
	}
	mrand.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})
	if len(candidates) > snodePoolProbeCount {
		candidates = candidates[:snodePoolProbeCount]
	}

	body := serviceNodesRequest()
	var lastErr error
	for _, node := range candidates {
		url := fmt.Sprintf("https://%s:%d/storage_rpc/v1", node.IP, node.Port)
		raw, err := httpPost(url, body, "application/json")
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", node.Address(), err)
			continue
		}
		var rpc snodeRPCResponse
		if err := json.Unmarshal(raw, &rpc); err != nil || len(rpc.Results) == 0 {
			lastErr = fmt.Errorf("%s: bad batch response", node.Address())
			continue
		}
		if rpc.Results[0].Code != 200 {
			lastErr = fmt.Errorf("%s: code %d", node.Address(), rpc.Results[0].Code)
			continue
		}
		states, err := parseServiceNodes(rpc.Results[0].Body)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", node.Address(), err)
			continue
		}
		pool := usableNodes(states)
		if len(pool) < requiredSnodesForAgreement {
			// Too few nodes to agree on: treat it as a failed answer.
			lastErr = fmt.Errorf("%s: only %d service nodes (want ≥%d)",
				node.Address(), len(pool), requiredSnodesForAgreement)
			continue
		}
		return pool, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no service node could be asked")
	}
	return nil, lastErr
}

// GetSnodePool returns a usable service-node pool, preferring the sources the
// official clients use in this order:
//
//  1. the on-disk cache, when it is fresh — no network at all;
//  2. a consensus fetched directly from service nodes we already know;
//  3. a seed node, which is only needed on the very first run (or when the
//     seed domains are the only reachable part of the network).
//
// It never returns an empty pool.
func GetSnodePool() ([]SnodeInfo, error) {
	cached, savedAt, cacheErr := loadPoolCache()
	if cacheErr == nil && len(cached) >= minSnodePoolCount && time.Since(savedAt) < poolTTLS {
		return cached, nil
	}

	// The nodes we already know: a previous run's cache when there is one,
	// otherwise the built-in bootstrap list, so a first run on a network that
	// blocks the seed domains can still start.
	known := cached
	if len(known) < 2 {
		known = bootstrapPool()
	}

	var snodeErr error
	if len(known) >= 2 {
		pool, err := fetchPoolFromSnodes(known)
		if err == nil {
			_ = savePoolCache(pool)
			return pool, nil
		}
		snodeErr = err
	}

	pool, seedErr := FetchSnodePool()
	if seedErr == nil {
		_ = savePoolCache(pool)
		return pool, nil
	}
	if len(cached) > 0 {
		// A stale pool still routes; better than refusing to run.
		return cached, nil
	}
	if snodeErr != nil {
		// Report both paths: the snode route failed *and* the seed route did.
		return nil, fmt.Errorf("could not fetch the service node list: from service nodes: %v; from seed nodes: %w",
			snodeErr, seedErr)
	}
	return nil, seedErr
}

// bootstrapPool turns the embedded "ip:port" strings into SnodeInfo values.
// They carry no keys, which is fine: only the address is needed to ask for
// the current list; real keys come back with the answer.
func bootstrapPool() []SnodeInfo {
	pool := make([]SnodeInfo, 0, len(bootstrapSnodes))
	for _, addr := range bootstrapSnodes {
		host, port, ok := splitHostPort(addr)
		if !ok {
			continue
		}
		pool = append(pool, SnodeInfo{IP: host, Port: port})
	}
	return pool
}

// Address renders the node as host:port for messages and URLs.
func (s SnodeInfo) Address() string {
	return fmt.Sprintf("%s:%d", s.IP, s.Port)
}

// splitHostPort parses the "ip:port" form used by the bootstrap list.
func splitHostPort(addr string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", 0, false
	}
	return host, port, true
}
