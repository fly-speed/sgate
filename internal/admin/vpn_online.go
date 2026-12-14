package admin

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const onlinePageSize = 64

func (h *Handler) vpnOnline(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "server" || h.view.OnlineVPNClients == nil || h.view.DisconnectVPNClient == nil {
		problem(w, 404, "仅服务端支持在线客户端管理")
		return
	}
	if r.Method == "POST" {
		var req struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &req, 1024) {
			return
		}
		if req.ID == "" {
			problem(w, 400, "缺少连接标识")
			return
		}
		if !h.view.DisconnectVPNClient(req.ID) {
			problem(w, 409, "该连接已结束，请刷新列表")
			return
		}
		reply(w, 200, map[string]bool{"ok": true})
		return
	}
	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		var err error
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 {
			problem(w, 400, "页码无效")
			return
		}
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	all := h.view.OnlineVPNClients()
	rows := all[:0]
	for _, c := range all {
		if q == "" || strings.Contains(strings.ToLower(c.Username), q) || strings.Contains(c.VPNIP.String(), q) || strings.Contains(strings.ToLower(c.Remote), q) || strings.Contains(c.Transport, q) {
			rows = append(rows, c)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].VPNIP.Less(rows[j].VPNIP) })
	pages := max(1, (len(rows)+onlinePageSize-1)/onlinePageSize)
	page = min(page, pages)
	start := (page - 1) * onlinePageSize
	reply(w, 200, map[string]any{"total": len(all), "matched": len(rows), "page": page, "pages": pages, "items": rows[start:min(start+onlinePageSize, len(rows))]})
}
