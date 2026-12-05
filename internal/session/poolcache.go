package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// PoolCachePath is where the service-node pool is persisted between runs,
// mirroring the official clients' database cache: a seed node is only
// contacted when there is no usable cache (typically the very first run).
// The command layer sets it next to config.json; when empty the cache is
// disabled and every call bootstraps from a seed node.
var PoolCachePath string

// poolCacheFile is the on-disk shape. SnodeInfo itself has no json tags (it
// is built from several wire formats), so the cache writes explicit fields.
type poolCacheFile struct {
	SavedAt time.Time       `json:"saved_at"`
	Snodes  []poolCacheNode `json:"snodes"`
}

type poolCacheNode struct {
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	X25519PKHex  string `json:"pubkey_x25519"`
	Ed25519PKHex string `json:"pubkey_ed25519"`
}

func toCacheNodes(pool []SnodeInfo) []poolCacheNode {
	out := make([]poolCacheNode, 0, len(pool))
	for _, n := range pool {
		if n.IP == "" || n.Port == 0 {
			continue
		}
		out = append(out, poolCacheNode{n.IP, n.Port, n.X25519PKHex, n.Ed25519PKHex})
	}
	return out
}

func fromCacheNodes(nodes []poolCacheNode) []SnodeInfo {
	out := make([]SnodeInfo, 0, len(nodes))
	for _, n := range nodes {
		if n.IP == "" || n.IP == "0.0.0.0" || n.Port == 0 {
			continue
		}
		out = append(out, SnodeInfo{IP: n.IP, Port: n.Port, X25519PKHex: n.X25519PKHex, Ed25519PKHex: n.Ed25519PKHex})
	}
	return out
}

// loadPoolCache reads the persisted pool. A missing or corrupt file is not an
// error for the caller: it just means there is no cache yet.
func loadPoolCache() ([]SnodeInfo, time.Time, error) {
	if PoolCachePath == "" {
		return nil, time.Time{}, os.ErrNotExist
	}
	data, err := os.ReadFile(PoolCachePath)
	if err != nil {
		return nil, time.Time{}, err
	}
	var c poolCacheFile
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, time.Time{}, err
	}
	pool := fromCacheNodes(c.Snodes)
	if len(pool) == 0 {
		return nil, time.Time{}, os.ErrNotExist
	}
	return pool, c.SavedAt, nil
}

// savePoolCache persists the pool atomically so an interrupted run never
// leaves a half-written file behind.
func savePoolCache(pool []SnodeInfo) error {
	if PoolCachePath == "" || len(pool) == 0 {
		return nil
	}
	nodes := toCacheNodes(pool)
	if len(nodes) == 0 {
		return nil
	}
	data, err := json.MarshalIndent(poolCacheFile{SavedAt: time.Now().UTC(), Snodes: nodes}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(PoolCachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".snode_pool_*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), PoolCachePath)
}
