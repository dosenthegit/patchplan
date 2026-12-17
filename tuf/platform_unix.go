//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func protected(p string, dir bool) error {
	for cur := p; ; cur = filepath.Dir(cur) {
		i, e := os.Lstat(cur)
		if e != nil {
			return e
		}
		if i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm()&0022 != 0 || i.Sys().(*syscall.Stat_t).Uid != 0 || !(i.IsDir() || cur == p && !dir && i.Mode().IsRegular()) {
			return errors.New("unsafe root-owned trust path")
		}
		if cur == filepath.Dir(cur) {
			break
		}
	}
	return nil
}
func stateDir(p string) error {
	if e := os.MkdirAll(p, 0700); e != nil {
		return e
	}
	return protected(p, true)
}
func lock(p string) (func(), error) {
	f, e := os.OpenFile(filepath.Join(p, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return func() { f.Close() }, nil
}

func adjustState(p *Policy) error { return nil }

func protectedTrust(p string) error { return protected(p, false) }
func replaceFile(src, dest string) error {
	if e := os.Rename(src, dest); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(dest))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
