package admin

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAdminRecoveryScripts(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) { testAdminRecoveryScript(t, role) })
	}
}

func testAdminRecoveryScript(t *testing.T, role string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("admin recovery requires a POSIX shell")
	}
	h, c := adminFixture(t)
	cookie, _ := setupAccount(t, h, c)
	script, err := filepath.Abs("../../bin/sgate-" + role + "-reset-admin.sh")
	if err != nil {
		t.Fatal(err)
	}
	run := func(ok bool) {
		t.Helper()
		out, err := exec.Command("sh", script, c.SetupTokenFile, c.UsersFile).CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("recovery: %v, %s", err, out)
		}
	}
	run(false)
	a, err := loadAccount(c.UsersFile)
	if err != nil || !a.verify("admin", "test-management-password") {
		t.Fatal("recovery changed an existing account")
	}
	if err := os.Remove(c.UsersFile); err != nil {
		t.Fatal(err)
	}
	run(true)
	first := c.InitialSetupToken()
	run(true)
	token := c.InitialSetupToken()
	if !validToken(first) || !validToken(token) || token == first {
		t.Fatal("recovery did not generate fresh tokens")
	}
	info, err := os.Stat(c.SetupTokenFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("token permissions: %v, %v", info, err)
	}
	// A full restart must preserve the token written by the script.
	h, err = New(c, h.view)
	if err != nil {
		t.Fatal(err)
	}
	if c.InitialSetupToken() != token {
		t.Fatal("restart replaced the recovery token")
	}
	for _, candidate := range []string{first, token} {
		w := request(h, "POST", "/api/setup", map[string]string{
			"username": "recovered-admin", "password": "new-admin-password", "setup_token": candidate,
		}, nil, "", "")
		want := 403
		if candidate == token {
			want = 200
		}
		if w.Code != want {
			t.Fatalf("setup: %d: %s", w.Code, w.Body.String())
		}
	}
	if _, err := os.Stat(c.SetupTokenFile); !os.IsNotExist(err) {
		t.Fatal("recovery token was not consumed")
	}
	if w := request(h, "GET", "/api/stats", nil, cookie, "", ""); w.Code != 401 {
		t.Fatal("old session survived recovery")
	}
	a, err = loadAccount(c.UsersFile)
	if err != nil || !a.verify("recovered-admin", "new-admin-password") || a.verify("admin", "test-management-password") {
		t.Fatal("recovered credentials not applied")
	}
	if err := os.Remove(c.UsersFile); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, c.SetupTokenFile); err != nil {
		t.Fatal(err)
	}
	run(false)
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "keep" {
		t.Fatal("recovery followed a symlink")
	}
}
