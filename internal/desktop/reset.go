package desktop

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"sgate/internal/admin"
)

// AdminResetTarget resolves the same inline or separate configuration as the
// setup panel. Recheck it after confirmation and after the child has stopped.
func (c *Client) AdminResetTarget() (admin.Config, error) {
	path, _, err := c.managementConfig()
	if err != nil {
		return admin.Config{}, err
	}
	cfg, err := admin.LoadConfig(path)
	if err != nil {
		return admin.Config{}, err
	}
	return cfg, cfg.CheckAdminReset()
}

// ResetAdmin runs off the window thread. The controller serializes commands
// until it returns. Only the owned child can be stopped through its stdin.
func (c *Client) ResetAdmin(target admin.Config) (string, error) {
	check := func() error {
		cfg, err := c.AdminResetTarget()
		if err != nil {
			return err
		}
		if cfg != target {
			return errors.New("管理配置已更改，请重新确认重置")
		}
		return nil
	}
	if err := check(); err != nil {
		return "", err
	}
	if s := c.Snapshot(); s.State == "running" || s.State == "stopping" {
		c.Stop()
		if !c.waitForStop() {
			return "", errors.New("客户端停止超时，未重置管理员")
		}
		if c.Snapshot().State != "stopped" {
			return "", errors.New("客户端未正常退出，未重置管理员，请查看日志")
		}
	}
	if err := check(); err != nil {
		return "", err
	}
	// A separately launched client may still be managing the same account.
	listener, err := net.Listen("tcp", target.Listen)
	if err != nil {
		return "", fmt.Errorf("管理端口不可用，未重置管理员，请检查其他客户端进程：%w", err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	if addr.IP.IsUnspecified() {
		addr.IP = net.IPv6loopback
		if host, _, _ := net.SplitHostPort(target.Listen); host != "::" {
			addr.IP = net.IPv4(127, 0, 0, 1)
		}
	}
	backup := target.UsersFile + "." + time.Now().Format("20060102-150405.000000000") + ".bak"
	// Same-directory links preserve the original ACL and never overwrite a file.
	if err = os.Link(target.UsersFile, backup); err != nil {
		listener.Close()
		return "", fmt.Errorf("备份管理员账号失败：%w", err)
	}
	if err = os.Remove(target.UsersFile); err != nil {
		listener.Close()
		return backup, fmt.Errorf("无法移出旧账号：%w", err)
	}
	listener.Close()
	// Let normal client startup create a private, one-use token.
	if err = c.Start(); err == nil {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if c.Snapshot().State != "running" {
				break
			}
			// The admin handler creates its token before binding the HTTP listener.
			if target.InitialSetupToken() != "" {
				if conn, dialErr := net.DialTimeout("tcp", addr.String(), 300*time.Millisecond); dialErr == nil {
					conn.Close()
					return backup, nil
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		c.Stop()
		if !c.waitForStop() {
			return backup, errors.New("未能确认客户端已停止，请检查日志与账号备份")
		}
		err = errors.New("客户端未能完成管理初始化，请查看日志")
	}
	// Do not replace an account created while the client was starting.
	if restoreErr := os.Link(backup, target.UsersFile); restoreErr != nil {
		return backup, fmt.Errorf("%w；未覆盖当前账号路径，请检查备份：%v", err, restoreErr)
	}
	return backup, fmt.Errorf("%w；已恢复原管理员账号", err)
}

func (c *Client) waitForStop() bool {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		s := c.Snapshot()
		if s.State != "running" && s.State != "stopping" {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}
