package app

import (
	"errors"
	"path/filepath"
)

// Hold the controller / worker locks across validation, disk commit and memory
// publication. A draft or pending new path must never alter active admission.
func (c *controller) saveMeshAccess(path string, data []byte, save func() error) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil || c.restartPending {
		return false, errors.New("服务正在停止或重启，无法更新接入授权")
	}
	running := c.current.vpn
	if c.role != "server" || running == nil || running.Config.Mesh == nil || c.worker == nil || c.worker.vpn == nil {
		return false, save()
	}
	active, err := filepath.Abs(running.Config.Mesh.AccessPath)
	if err != nil {
		return false, err
	}
	target, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	if running.Config.Mesh.AccessPath == "" || active != target {
		return false, save()
	}
	worker := c.worker.vpn
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.health.State != "starting" && worker.health.State != "listening" {
		return false, save()
	}
	prepared, err := running.WithMeshAccess(data)
	if err != nil {
		return false, err
	}
	if err = save(); err != nil {
		return false, err
	}
	if worker.server == nil {
		worker.meshAccess = prepared.Config.Mesh
	} else {
		worker.server.UpdateMeshAccess(prepared.Config.Mesh)
	}
	c.current.vpn = prepared
	return true, nil
}
