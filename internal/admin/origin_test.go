package admin

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
)

func TestSameOriginBehindProxy(t *testing.T) {
	for _, tc := range []struct {
		name, origin, site   string
		tls, forwarded, want bool
	}{
		{name: "direct HTTP", origin: "http://backend:8080", want: true},
		{name: "direct HTTPS", origin: "https://backend:8080", tls: true, want: true},
		{name: "proxy HTTPS", origin: "https://admin.example.com", site: "same-origin", want: true},
		{name: "proxy HTTP", origin: "http://admin.example.com", site: "same-origin", want: true},
		{name: "cross site", origin: "https://attacker.example", site: "cross-site"},
		{name: "same site subdomain", origin: "https://other.example.com", site: "same-site"},
		{name: "no browser evidence", origin: "https://admin.example.com"},
		{name: "forwarded headers alone", origin: "https://admin.example.com", forwarded: true},
		{name: "null origin", origin: "null", site: "same-origin"},
		{name: "invalid origin", origin: "://invalid", site: "same-origin"},
		{name: "credentials", origin: "https://user@admin.example.com", site: "same-origin"},
		{name: "path", origin: "https://admin.example.com/admin/", site: "same-origin"},
		{name: "query", origin: "https://admin.example.com?", site: "same-origin"},
		{name: "fragment", origin: "https://admin.example.com#fragment", site: "same-origin"},
		{name: "invalid scheme", origin: "file://admin.example.com", site: "same-origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://backend:8080/api/setup", nil)
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Sec-Fetch-Site", tc.site)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.forwarded {
				r.Header.Set("X-Forwarded-Host", "admin.example.com")
				r.Header.Set("X-Forwarded-Proto", "https")
			}
			if got := sameOrigin(r); got != tc.want {
				t.Fatalf("sameOrigin = %v, want %v", got, tc.want)
			}
		})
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
		r.Host = upstream.Host // Nginx's default proxy Host, with TLS terminated upstream.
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
	if response := call("setup", "https://attacker.example", "cross-site"); response.StatusCode != 403 {
		t.Fatal("cross-site setup allowed", response.StatusCode)
	}
	if response := call("setup", frontend.URL, ""); response.StatusCode != 403 {
		t.Fatal("proxy request without same-origin evidence allowed", response.StatusCode)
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
