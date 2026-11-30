package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
)

func TestManagementDoesNotRestrictRequestOrigin(t *testing.T) {
	h, _ := adminFixture(t)
	for _, origin := range []string{"", "http://other.example", "https://admin.example", "null", "://invalid"} {
		r := httptest.NewRequest("GET", "/api/status", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("Origin %q blocked: %d", origin, w.Code)
		}
		r = httptest.NewRequest("GET", "/api/stats", nil)
		r.Header.Set("Origin", origin)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("session check bypassed", w.Code)
		}
	}
}

func TestAdminSetupAndLoginThroughTLSProxy(t *testing.T) {
	h, cfg := adminFixture(t)
	backend := httptest.NewServer(h)
	defer backend.Close()
	upstream, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	director := proxy.Director
	proxy.Director = func(r *http.Request) {
		director(r)
		r.Host = upstream.Host
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	frontend := httptest.NewTLSServer(proxy)
	defer frontend.Close()
	call := func(path, origin, site string) *http.Response {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"username": "admin", "password": "proxy-admin-password", "setup_token": cfg.InitialSetupToken(),
		})
		r, err := http.NewRequest("POST", frontend.URL+"/api/"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", site)
		response, err := frontend.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	for _, path := range []string{"setup", "login"} {
		response := call(path, frontend.URL, "same-origin")
		if response.StatusCode != 200 {
			t.Fatal(path, response.StatusCode)
		}
		cookies := response.Cookies()
		if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
			t.Fatal("proxy session cookie missing security flags", cookies)
		}
	}
}
