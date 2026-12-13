//go:build linux

package aclservice

import (
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func bindProcessCPU(cpu int) error {
	var allowed, mask unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		return err
	}
	if !allowed.IsSet(cpu) {
		return fmt.Errorf("CPU %d is outside the startup affinity mask", cpu)
	}
	mask.Set(cpu)
	// The runtime synchronizes this change across all its OS threads, including
	// the template thread from which future Go threads inherit their CPU mask.
	_, _, errno := syscall.AllThreadsSyscall(unix.SYS_SCHED_SETAFFINITY, 0, unsafe.Sizeof(mask), uintptr(unsafe.Pointer(&mask)))
	runtime.KeepAlive(&mask)
	if errno != 0 && errno != syscall.ENOTSUP {
		return errno
	}
	// CGO builds cannot use AllThreadsSyscall. Also verify externally created
	// threads and any startup races: only return after a stable all-thread scan.
	for pass := 0; pass < 8; pass++ {
		entries, err := os.ReadDir("/proc/self/task")
		if err != nil {
			return err
		}
		changed := false
		for _, entry := range entries {
			tid, err := strconv.Atoi(entry.Name())
			if err != nil {
				continue
			}
			var current unix.CPUSet
			if err = unix.SchedGetaffinity(tid, &current); errors.Is(err, unix.ESRCH) {
				continue
			} else if err != nil {
				return err
			}
			if current == mask {
				continue
			}
			if err = unix.SchedSetaffinity(tid, &mask); errors.Is(err, unix.ESRCH) {
				continue
			} else if err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			// Binding OS threads does not change GOMAXPROCS. In particular,
			// compatibility defaults can disable Go's automatic CPU-limit updates.
			// Report both so a single-CPU deployment can verify app_threads too.
			log.Printf("process CPU affinity: logical CPU %d; GOMAXPROCS at bind=%d", cpu, runtime.GOMAXPROCS(0))
			return nil
		}
		runtime.Gosched()
	}
	return errors.New("runtime thread affinity did not stabilize during startup")
}

// PR_SET_TIMERSLACK affects only the calling thread. Set all runtime threads
// before serving, so later threads inherit the same tolerance.
func setTimerSlack(us int) error {
	_, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_TIMERSLACK, uintptr(us)*1000, 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
