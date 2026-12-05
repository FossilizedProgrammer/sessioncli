package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestGetSnodePoolColdStart measures a first run with no cache: it must get a
// full pool from the built-in bootstrap list without waiting on a seed node.
func TestGetSnodePoolColdStart(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	dir := t.TempDir()
	old := PoolCachePath
	PoolCachePath = filepath.Join(dir, "snode_pool.json")
	defer func() { PoolCachePath = old }()

	start := time.Now()
	pool, err := GetSnodePool()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("cold start failed after %v: %v", elapsed, err)
	}
	if len(pool) < minSnodePoolCount {
		t.Fatalf("pool too small: %d nodes", len(pool))
	}
	t.Logf("cold start: %d nodes in %v", len(pool), elapsed)
	if elapsed > 45*time.Second {
		t.Errorf("cold start took %v; it should not be waiting on a seed node", elapsed)
	}
	if _, err := os.Stat(PoolCachePath); err != nil {
		t.Fatalf("pool was not persisted: %v", err)
	}

	// A second call must be served from the cache with no network at all.
	start = time.Now()
	pool2, err := GetSnodePool()
	if err != nil {
		t.Fatalf("warm call failed: %v", err)
	}
	if len(pool2) != len(pool) {
		t.Fatalf("warm call returned a different pool: %d vs %d", len(pool2), len(pool))
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("warm call took %v, expected it to be served from the cache", d)
	}
}
