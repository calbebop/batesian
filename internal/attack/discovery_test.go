package attack

import "testing"

func TestDiscoveryCacheRoundTrip(t *testing.T) {
	c := NewDiscoveryCache()

	if _, ok := c.LegacyEndpoint("http://x"); ok {
		t.Fatal("expected miss on empty cache")
	}
	c.RememberLegacy("http://x", "http://x/mcp")
	ep, ok := c.LegacyEndpoint("http://x")
	if !ok || ep != "http://x/mcp" {
		t.Fatalf("want remembered endpoint, got %q ok=%v", ep, ok)
	}
	// Overwrite: a later successful walk may relocate the handler.
	c.RememberLegacy("http://x", "http://x/api")
	if ep, _ = c.LegacyEndpoint("http://x"); ep != "http://x/api" {
		t.Fatalf("want updated endpoint, got %q", ep)
	}
	c.ForgetLegacy("http://x", "http://x/mcp")
	if ep, _ = c.LegacyEndpoint("http://x"); ep != "http://x/api" {
		t.Fatalf("stale eviction removed newer endpoint: %q", ep)
	}
	c.ForgetLegacy("http://x", "http://x/api")
	if ep, ok = c.LegacyEndpoint("http://x"); ok {
		t.Fatalf("forgotten endpoint still cached: %q", ep)
	}
}

func TestDiscoveryCacheNilSafe(t *testing.T) {
	var c *DiscoveryCache
	if _, ok := c.LegacyEndpoint("http://x"); ok {
		t.Fatal("nil LegacyEndpoint must miss")
	}
	c.RememberLegacy("http://x", "http://x/mcp") // must not panic
	c.ForgetLegacy("http://x", "http://x/mcp")
}
