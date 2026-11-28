//go:build linux

package aclservice

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"testing"
)

func TestCPUAffinityCoversExistingAndNewRuntimeThreads(t *testing.T) {
	if os.Getenv("SGATE_AFFINITY_CHILD") != "1" {
		var before, after unix.CPUSet
		unix.SchedGetaffinity(0, &before)
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestCPUAffinityCoversExistingAndNewRuntimeThreads$")
		cmd.Env = append(os.Environ(), "SGATE_AFFINITY_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated affinity test: %v\n%s", err, out)
		}
		unix.SchedGetaffinity(0, &after)
		if before != after {
			t.Fatal("child changed parent affinity")
		}
		return
	}
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		t.Fatal(err)
	}
	cpu := -1
	for i := 0; i < 1024; i++ {
		if allowed.IsSet(i) {
			cpu = i
			break
		}
	}
	if cpu < 0 {
		t.Fatal("no allowed CPU")
	}
	if err := ApplyCPUAffinity(strconv.Itoa(cpu)); err != nil {
		t.Fatal(err)
	}
	// Force new OS threads after binding, not only goroutines on the old M.
	var wg sync.WaitGroup
	ready := make(chan struct{}, 8)
	release := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ready <- struct{}{}
			<-release
		}()
	}
	for i := 0; i < 8; i++ {
		<-ready
	}
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		tid, _ := strconv.Atoi(entry.Name())
		var mask unix.CPUSet
		if err := unix.SchedGetaffinity(tid, &mask); err == unix.ESRCH {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		if mask.Count() != 1 || !mask.IsSet(cpu) {
			t.Error(fmt.Sprintf("thread %d did not inherit CPU %d", tid, cpu))
		}
	}
	close(release)
	wg.Wait()
}
