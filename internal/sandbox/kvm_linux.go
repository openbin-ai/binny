//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"syscall"
)

// kvmGroup is the gid that owns /dev/kvm on the host ("" if unknown). The
// container runs as the host user without their supplementary groups, so the
// group has to be added back for the device to be openable.
func kvmGroup() string {
	fi, err := os.Stat("/dev/kvm")
	if err != nil {
		return ""
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprint(st.Gid)
	}
	return ""
}
