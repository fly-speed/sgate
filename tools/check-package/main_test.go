package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseGate(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		safe       bool
	}{
		{"sgate.key", "x", false}, {"admin-client-users.json", "{}", false}, {"ca.pem", "x", false},
		{"admin-server-setup.token", "x", false}, {"identity.txt", "-----BEGIN " + "EC PRIVATE KEY-----", false},
		{"app.cf", " password = 'not-a-placeholder'", false}, {"app.json", `[{"password":"x"}]`, false},
		{"app.cf", " password = 'replace-with-your-password'", true}, {"app.json", `{"accounts":[]}`, true},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.name), []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		if (check(dir) == nil) != tc.safe {
			t.Errorf("unexpected verdict for %s", tc.name)
		}
	}
}
