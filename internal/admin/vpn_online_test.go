package admin

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	"sgate/internal/vpn"
)

func TestOnlineVPNClients(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	const url = "/api/vpn-online"
	h.view.Role = "server"
	n := 130
	h.view.OnlineVPNClients = func() []vpn.OnlineClient {
		rows := make([]vpn.OnlineClient, 0, n)
		for i := n; i > 0; i-- {
			rows = append(rows, vpn.OnlineClient{ID: fmt.Sprint(i), Username: fmt.Sprintf("User%03d", i), VPNIP: netip.AddrFrom4([4]byte{10, 77, 1, byte(i)}), Transport: "quic"})
		}
		return rows
	}
	calls := 0
	h.view.DisconnectVPNClient = func(id string) bool { calls++; return id == "129" }
	get := func(query string, page, matched, count, first int) {
		t.Helper()
		w := request(h, "GET", url+query, nil, cookie, "", "")
		var view struct {
			Total, Matched, Page, Pages int
			Items                       []vpn.OnlineClient
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Total != n || view.Page != page || view.Matched != matched || view.Pages != max(1, (matched+63)/64) || len(view.Items) != count || count > 0 && view.Items[0].ID != fmt.Sprint(first) {
			t.Fatalf("%s %d %s", query, w.Code, w.Body.String())
		}
	}
	get("", 1, 130, 64, 1)
	get("?page=2", 2, 130, 64, 65)
	get("?page=3", 3, 130, 2, 129)
	get("?q=uSeR130", 1, 1, 1, 130)
	get("?q=10.77.1.129", 1, 1, 1, 129)
	get("?q=UNKNOWN", 1, 0, 0, 0)
	n = 128
	get("?page=3", 2, 128, 64, 65)
	n = 0
	get("", 1, 0, 0, 0)
	body := map[string]string{"id": "129"}
	if request(h, "GET", url, nil, nil, "", "").Code != 401 || request(h, "POST", url, body, cookie, "", "").Code != 403 || request(h, "GET", url+"?page=-1", nil, cookie, "", "").Code != 400 {
		t.Fatal("access or validation")
	}
	h.view.Role = "client"
	if request(h, "POST", url, body, cookie, csrf, "").Code != 404 || request(h, "GET", url, nil, cookie, "", "").Code != 404 || calls != 0 {
		t.Fatal("client role")
	}
	h.view.Role = "server"
	if request(h, "POST", url, body, cookie, csrf, "").Code != 200 || calls != 1 {
		t.Fatal("disconnect")
	}
	body["id"] = "expired"
	if request(h, "POST", url, body, cookie, csrf, "").Code != 409 {
		t.Fatal("expired session")
	}
}
