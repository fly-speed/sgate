package admin

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

func TestForwardedProtocolControlsCookie(t *testing.T) {
	for _, tc := range []struct {
		name, proto string
		tls, secure bool
	}{
		{name: "direct HTTP"},
		{name: "direct HTTPS", tls: true, secure: true},
		{name: "HTTP outside HTTPS backend", proto: "http", tls: true},
		{name: "HTTPS outside HTTP backend", proto: "https", secure: true},
		{name: "proxy chain", proto: "http, https", tls: true},
		{name: "unrecognized header falls back", proto: "unknown", tls: true, secure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://backend/api/login", nil)
			r.RemoteAddr = "192.0.2.1:1234"
			r.Header.Set("X-Forwarded-Proto", tc.proto)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if secureRequest(r) != tc.secure {
				t.Fatalf("Secure=%v, want %v", secureRequest(r), tc.secure)
			}
		})
	}
}

func TestHTTPManagementThroughTLSBackend(t *testing.T) {
	h, cfg := adminFixture(t)
	backend := httptest.NewTLSServer(h)
	defer backend.Close()
	upstream, _ := url.Parse(backend.URL)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport = backend.Client().Transport
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		director(r)
		r.Header.Set("X-Forwarded-Proto", "http") // Nginx must overwrite incoming values.
	}
	frontend := httptest.NewServer(proxy)
	defer frontend.Close()
	client := frontend.Client()
	client.Jar, _ = cookiejar.New(nil)
	call := func(method, path, origin, body, csrf string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest(method, frontend.URL+path, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("X-Forwarded-Proto", "https")
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	if response := call("GET", "/api/status", frontend.URL, "", ""); response.StatusCode != 200 {
		t.Fatal("same-origin status rejected", response.StatusCode)
	}
	if response := call("GET", "/api/status", "http://other.example", "", ""); response.StatusCode != 200 {
		t.Fatal("origin header unexpectedly blocked status", response.StatusCode)
	}
	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "trusted-proxy-password", "setup_token": cfg.InitialSetupToken()})
	response := call("POST", "/api/setup", frontend.URL, string(body), "")
	if response.StatusCode != 200 {
		t.Fatal("setup failed", response.StatusCode)
	}
	cookies := response.Cookies()
	if len(cookies) != 1 || cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("wrong HTTP cookie flags", cookies)
	}
	var session struct {
		CSRF string `json:"csrf"`
	}
	if err := json.NewDecoder(response.Body).Decode(&session); err != nil {
		t.Fatal(err)
	}
	if response := call("GET", "/api/stats", frontend.URL, "", ""); response.StatusCode != 200 {
		t.Fatal("HTTP browser cookie was not persisted", response.StatusCode)
	}
	if response := call("POST", "/api/logout", frontend.URL, "{}", session.CSRF); response.StatusCode != 200 {
		t.Fatal("logout failed", response.StatusCode)
	}
	if response := call("GET", "/api/stats", frontend.URL, "", ""); response.StatusCode != 401 {
		t.Fatal("logout did not revoke session", response.StatusCode)
	}
	response = call("POST", "/api/login", frontend.URL, `{"username":"admin","password":"trusted-proxy-password"}`, "")
	if response.StatusCode != 200 {
		t.Fatal("login failed", response.StatusCode)
	}
	if response := call("GET", "/api/stats", frontend.URL, "", ""); response.StatusCode != 200 {
		t.Fatal("HTTP login cookie was not persisted", response.StatusCode)
	}
}
