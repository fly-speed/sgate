package admin

import (
	"context"
	"errors"
	"os"
	"testing"

	"sgate/internal/vpn"
)

func TestMeshProbeAPIAuthenticatesLimitsAndDoesNotSave(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	h.view.Role = "server"
	before, _ := os.ReadFile(h.view.AppConfigPath)
	calls := 0
	h.view.TestMeshEndpoints = func(_ context.Context, id string, endpoints []string, fields map[string]string) ([]vpn.MeshEndpointProbe, error) {
		calls++
		if id != "node-b" || len(endpoints) != 1 || fields["vpn-mesh-ca"] != "draft-ca.pem" {
			t.Fatal(id, endpoints, fields)
		}
		return []vpn.MeshEndpointProbe{{Endpoint: endpoints[0], OK: true, Stage: "tls", ElapsedMS: 5}}, nil
	}
	body := map[string]any{"id": "node-b", "endpoints": []string{"tcp://127.0.0.1:8447"}, "fields": map[string]string{"vpn-mesh-ca": "draft-ca.pem", "vpn-network": "10.77.0.0/24", "vpn-mesh-network": "10.77.0.64/26"}}
	if w := request(h, "POST", "/api/vpn-mesh-probe", body, nil, "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(h, "POST", "/api/vpn-mesh-probe", body, cookie, "", ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := request(h, "POST", "/api/vpn-mesh-probe", map[string]any{"id": "node-b", "endpoints": []string{"udp://127.0.0.1:0"}}, cookie, csrf, ""); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := request(h, "POST", "/api/vpn-mesh-probe", map[string]any{"id": "node-b", "endpoints": []string{"tcp://127.0.0.1:8447"}, "fields": map[string]string{"password": "not-allowed"}}, cookie, csrf, ""); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if calls != 0 {
		t.Fatal("invalid request triggered a probe")
	}
	if w := request(h, "POST", "/api/vpn-mesh-probe", body, cookie, csrf, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for i := 0; i < cap(h.probeGate); i++ {
		h.probeGate <- struct{}{}
	}
	if w := request(h, "POST", "/api/vpn-mesh-probe", body, cookie, csrf, ""); w.Code != 429 {
		t.Fatal(w.Code)
	}
	for len(h.probeGate) > 0 {
		<-h.probeGate
	}
	after, _ := os.ReadFile(h.view.AppConfigPath)
	if string(before) != string(after) {
		t.Fatal("probe saved configuration")
	}
	h.view.TestMeshEndpoints = func(context.Context, string, []string, map[string]string) ([]vpn.MeshEndpointProbe, error) {
		return nil, errors.New("private-key-content-must-not-leak")
	}
	w := request(h, "POST", "/api/vpn-mesh-probe", body, cookie, csrf, "")
	if w.Code != 400 || object(t, w)["error"] != "无法加载组网探测证书，请先配置可用的 CA、节点证书和私钥。" {
		t.Fatal(w.Code, w.Body.String())
	}
	h.view.TestMeshEndpoints = func(context.Context, string, []string, map[string]string) ([]vpn.MeshEndpointProbe, error) {
		return nil, &vpn.ValidationError{Fields: []string{"vpn-mesh-network"}, Message: "本节点 vpn-mesh-network 必须是 vpn-network 范围内的规范 IPv4 子网。"}
	}
	w = request(h, "POST", "/api/vpn-mesh-probe", body, cookie, csrf, "")
	if w.Code != 400 || object(t, w)["field_errors"].(map[string]any)["vpn-mesh-network"] == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	h.view.Role = "client"
	if w := request(h, "POST", "/api/vpn-mesh-probe", body, cookie, csrf, ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
}
