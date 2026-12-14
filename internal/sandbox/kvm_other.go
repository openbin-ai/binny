//go:build !linux

package sandbox

// kvmGroup: /dev/kvm only exists on Linux.
func kvmGroup() string { return "" }
