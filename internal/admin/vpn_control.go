package admin

import (
	"errors"
	"net/http"
	"sgate/internal/vpn"
)

func (h *Handler) controlVPN(w http.ResponseWriter, r *http.Request) {
	if (h.view.Role != "client" && h.view.Role != "server") || h.view.ControlVPN == nil {
		problem(w, 404, "当前服务不支持手动控制 VPN")
		return
	}
	if err := h.view.ControlVPN(r.URL.Path == "/api/vpn-start"); err != nil {
		var invalid *vpn.ValidationError
		if errors.As(err, &invalid) {
			current, _ := regularRead(h.view.AppConfigPath, 1<<20)
			h.configValidationProblem(w, err, string(current))
		} else {
			problem(w, 400, err.Error())
		}
		return
	}
	var runtime any
	if h.view.Runtime != nil {
		runtime = h.view.Runtime()
	}
	reply(w, 200, map[string]any{"ok": true, "runtime": runtime})
}

func (h *Handler) diagnoseVPN(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "client" || h.view.DiagnoseVPN == nil {
		problem(w, 404, "仅客户端支持 VPN 网络诊断")
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	if !decode(w, r, &req, 1024) {
		return
	}
	result, err := h.view.DiagnoseVPN(r.Context(), req.Target)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	reply(w, 200, result)
}
