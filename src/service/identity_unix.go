//go:build !windows

package service

import "syscall"

func setGroupIDs(gid int) error {
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	return syscall.Setgid(gid)
}

func setUserID(uid int) error { return syscall.Setuid(uid) }
