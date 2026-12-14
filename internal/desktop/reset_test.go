package desktop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAdminResetSafeguards(t *testing.T) {
	c := New(t.TempDir())
	dir := filepath.Dir(c.Config)
	write := func(name, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	write(c.Config, "service client {\nadmin-config = local/admin.cf\n}\n")
	dir = filepath.Join(dir, "local")
	write(filepath.Join(dir, "admin.cf"), fmt.Sprintf("listen = %s\nusers-file = user.json\nsetup-token-file = pending.token\n", listener.Addr()))
	user := filepath.Join(dir, "user.json")
	token := filepath.Join(dir, "pending.token")
	if _, err = c.AdminResetTarget(); err == nil {
		t.Fatal("missing account accepted")
	}
	write(user, "{}")
	if _, err = c.AdminResetTarget(); err == nil {
		t.Fatal("invalid account accepted")
	}
	account := fmt.Sprintf(`{"username":"admin","salt":"%032x","password_hash":"%064x","iterations":600000}`, 1, 2)
	write(user, account)
	target, err := c.AdminResetTarget()
	if err != nil || target.UsersFile != user {
		t.Fatal(target, err)
	}
	if backup, err := c.ResetAdmin(target); err == nil || backup != "" {
		t.Fatal("occupied port", backup, err)
	}
	listener.Close()
	write(token, strings.Repeat("a", 64))
	if backup, err := c.ResetAdmin(target); err == nil || backup != "" {
		t.Fatal("stale token", backup, err)
	}
	if err := os.Remove(token); err != nil {
		t.Fatal(err)
	}
	changed := target
	changed.UsersFile += ".other"
	if backup, err := c.ResetAdmin(changed); err == nil || backup != "" {
		t.Fatal("changed configuration", backup, err)
	}
	// The test directory has no client executable, so Start must roll back.
	backup, err := c.ResetAdmin(target)
	if err == nil || backup == "" {
		t.Fatal(backup, err)
	}
	for _, name := range []string{user, backup} {
		b, err := os.ReadFile(name)
		if err != nil || string(b) != account {
			t.Fatal("account not preserved", name, err)
		}
	}
}

// Set SGATE_TEST_CLIENT to a built sgate-client to exercise the real control
// pipe and Web API without touching the installed configuration.
func TestResetAdminWithClient(t *testing.T) {
	exe := os.Getenv("SGATE_TEST_CLIENT")
	if exe == "" {
		t.Skip("set SGATE_TEST_CLIENT to run the desktop integration test")
	}
	c := New(t.TempDir())
	var err error
	c.Executable, err = filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(c.Config)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	web, err := filepath.Abs("../../web/admin")
	if err != nil {
		t.Fatal(err)
	}
	template, err := os.ReadFile("../../samples/windows-client.cf")
	if err != nil {
		t.Fatal(err)
	}
	port := func() string {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	}
	management := port()
	config := strings.NewReplacer("../web/admin", filepath.ToSlash(web), ":9081", ":"+management, "|9000", "|"+port()).Replace(string(template))
	if err = os.WriteFile(c.Config, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "sgate.key"), []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		c.Stop()
		if !c.waitForStop() {
			t.Error("child not stopped")
		}
	}()
	base := "http://127.0.0.1:" + management + "/admin/api/"
	client := &http.Client{Timeout: 3 * time.Second}
	setup := func(name, token string) *http.Cookie {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": name, "password": "isolated-reset-test", "setup_token": token})
		r, e := client.Post(base+"setup", "application/json", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		if r.StatusCode != 200 || len(r.Cookies()) == 0 || c.InitialSetupToken() != "" {
			t.Fatal("setup failed", r.Status)
		}
		return r.Cookies()[0]
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && c.Snapshot().State == "running" {
		if r, e := client.Get(base + "status"); e == nil {
			r.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	first := c.InitialSetupToken()
	if first == "" {
		t.Fatal("missing first token", c.Snapshot())
	}
	old := setup("original", first)
	for _, running := range []bool{true, false} {
		if !running {
			c.Stop()
			if !c.waitForStop() {
				t.Fatal("stop timeout")
			}
		}
		target, e := c.AdminResetTarget()
		if e != nil {
			t.Fatal(e)
		}
		original, e := os.ReadFile(target.UsersFile)
		if e != nil {
			t.Fatal(e)
		}
		backup, e := c.ResetAdmin(target)
		if e != nil {
			t.Fatal(e)
		}
		saved, e := os.ReadFile(backup)
		if e != nil || !bytes.Equal(saved, original) {
			t.Fatal("wrong backup", e)
		}
		fresh := c.InitialSetupToken()
		if fresh == "" || fresh == first {
			t.Fatal("token was not rotated")
		}
		replacement := setup("replacement", fresh)
		req, _ := http.NewRequest(http.MethodGet, base+"stats", nil)
		req.AddCookie(old)
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatal("old session still authorized", res.Status)
		}
		first, old = fresh, replacement
	}
}
