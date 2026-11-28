//go:build !linux

package aclservice

import "errors"

func bindProcessCPU(int) error { return errors.New("CPU affinity is supported only on Linux") }
