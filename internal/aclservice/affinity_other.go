//go:build !linux

package aclservice

import "errors"

func bindProcessCPU(int) error { return errors.New("CPU affinity is supported only on Linux") }
func setTimerSlack(int) error  { return errors.New("timer slack requires Linux") }
