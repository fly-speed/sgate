package aclservice

import (
	"fmt"
	"strconv"
	"strings"
)

// This is a process setting, like app_threads, and is applied only at startup.
// Missing / -1 keeps the launcher's CPU mask. No transport chooses a CPU itself.
func affinityCPU(value string) (int, error) {
	if strings.TrimSpace(value) == "" {
		return -1, nil
	}
	cpu, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || cpu < -1 || cpu > 1023 {
		return -1, fmt.Errorf("app_cpu_affinity must be -1 or a logical CPU number in 0..1023")
	}
	return cpu, nil
}
func ValidateCPUAffinity(value string) error { _, err := affinityCPU(value); return err }
func ApplyCPUAffinity(value string) error {
	cpu, err := affinityCPU(value)
	if err != nil || cpu < 0 {
		return err
	}
	if err := bindProcessCPU(cpu); err != nil {
		return fmt.Errorf("app_cpu_affinity: %w", err)
	}
	return nil
}
