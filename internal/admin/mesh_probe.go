package admin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"sgate/internal/vpn"
)

func (h *Handler) testMeshEndpoints(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "server" || h.view.TestMeshEndpoints == nil {
		problem(w, 404, "服务端组网端点探测不可用")
		return
	}
	var input struct {
		ID        string            `json:"id"`
		Endpoints []string          `json:"endpoints"`
		Fields    map[string]string `json:"fields"`
	}
	if !decode(w, r, &input, 24<<10) {
		return
	}
	if err := vpn.ValidateMeshProbeTargets(input.ID, input.Endpoints); err != nil {
		problem(w, 400, "请填写有效节点 ID 和 1～8 个 IPv4 外层端点（QUIC、UDP、TCP 或 WSS）")
		return
	}
	for key, value := range input.Fields {
		if (key != "vpn-mesh-ca" && key != "vpn-mesh-cert" && key != "vpn-mesh-key" && key != "vpn-mesh-peer-key" && key != "vpn-network" && key != "vpn-mesh-network") || len(value) > 4095 || strings.ContainsAny(value, "\r\n\x00") {
			problem(w, 400, "组网探测包含不支持的参数")
			return
		}
	}
	select {
	case h.probeGate <- struct{}{}:
		defer func() { <-h.probeGate }()
	default:
		problem(w, 429, "正在进行的连接测试过多，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	results, err := h.view.TestMeshEndpoints(ctx, input.ID, input.Endpoints, input.Fields)
	if err != nil {
		var invalid *vpn.ValidationError
		if errors.As(err, &invalid) {
			fields := map[string]string{}
			for _, field := range invalid.Fields {
				fields[field] = invalid.Message
			}
			reply(w, 400, map[string]any{"error": invalid.Message, "field_errors": fields})
			return
		}
		problem(w, 400, "无法加载组网探测证书，请先配置可用的 CA、节点证书和私钥。")
		return
	}
	reply(w, 200, map[string]any{"results": results})
}
