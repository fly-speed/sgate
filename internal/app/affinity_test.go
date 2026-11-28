package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCPUAffinityRemainsAProcessRestartSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.cf")
	for _, value := range []string{"-1", "0", "1", "1023", "1024", "-2", "bad"} {
		text := "service test {\n master_service = 127.0.0.1|0\n app_cpu_affinity = " + value + "\n}\n"
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		controls, err := processSettings(path)
		if value == "1024" || value == "-2" || value == "bad" {
			if err == nil {
				t.Fatal("invalid process affinity accepted", value)
			}
			continue
		}
		if err != nil || controls["app_cpu_affinity"] != value {
			t.Fatal("affinity omitted from process restart comparison", controls, err)
		}
	}
}
