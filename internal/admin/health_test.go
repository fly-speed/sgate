package admin

import "testing"

func TestAuthenticatedTransportHealthEndpoint(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, _ := setupAccount(t, h, cfg)
	if got := request(h, "GET", "/api/health", nil, nil, "", ""); got.Code != 401 {
		t.Fatal("health exposed without authentication", got.Code)
	}
	healthy := false
	h.view.Runtime = func() any {
		return map[string]any{"healthy": healthy, "running": true, "quic": map[string]any{"enabled": true, "healthy": healthy, "state": "recovering"}, "private_configuration": "must not be exposed"}
	}
	got := request(h, "GET", "/api/health", nil, cookie, "", "")
	if got.Code != 503 || object(t, got)["healthy"] != false {
		t.Fatal("failed UDP listener reported healthy", got.Body.String())
	}
	if _, found := object(t, got)["private_configuration"]; found {
		t.Fatal("health leaked unrelated runtime fields")
	}
	stats := request(h, "GET", "/api/stats", nil, cookie, "", "")
	if stats.Code != 200 || object(t, stats)["health"].(map[string]any)["healthy"] != false {
		t.Fatal("polling stats hid degraded health")
	}
	healthy = true
	got = request(h, "GET", "/api/health", nil, cookie, "", "")
	if got.Code != 200 || object(t, got)["healthy"] != true {
		t.Fatal("recovered transport stayed unhealthy")
	}
}

func TestStatsDedicatedHealth(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, _ := setupAccount(t, h, cfg)
	h.view.Runtime = func() any { t.Fatal("stats built full status"); return nil }
	calls := 0
	h.view.Health = func() RuntimeHealth {
		calls++
		return RuntimeHealth{Running: true, Healthy: calls > 1, VPN: map[string]int{"sample": calls}}
	}
	if got := request(h, "GET", "/api/stats", nil, nil, "", ""); got.Code != 401 || calls != 0 {
		t.Fatal("unauthenticated polling")
	}
	if got := request(h, "GET", "/api/health", nil, cookie, "", ""); got.Code != 503 {
		t.Fatal(got.Code)
	}
	got := request(h, "GET", "/api/stats", nil, cookie, "", "")
	health := object(t, got)["health"].(map[string]any)
	if calls != 2 || health["healthy"] != true || health["vpn"].(map[string]any)["sample"] != float64(2) {
		t.Fatal(health)
	}
}
