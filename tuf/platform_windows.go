//go:build windows

package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"unsafe"
)

// The administrator provisions protected policy and executable ACLs. The
// caller owns its cache; a user-context WinGet cache is not a SYSTEM cache.
func protected(p string, dir bool) error {
	for cur := p; ; cur = filepath.Dir(cur) {
		ptr, e := windows.UTF16PtrFromString(cur)
		if e != nil {
			return e
		}
		a, e := windows.GetFileAttributes(ptr)
		if e != nil {
			return e
		}
		if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("reparse point in TUF trust path")
		}
		if (cur != p || dir) && a&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return errors.New("invalid TUF directory")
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
	if e := protected(p, true); e != nil {
		return e
	}
	return safeACL(p, true)
}
func lock(p string) (func(), error) {
	f, e := os.OpenFile(filepath.Join(p, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	var ov windows.Overlapped
	if e = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov); e != nil {
		f.Close()
		return nil, e
	}
	return func() { f.Close() }, nil
}

func adjustState(p *Policy) error {
	token := windows.GetCurrentProcessToken()
	user, e := token.GetTokenUser()
	if e != nil {
		return e
	}
	if user.User.Sid.String() != "S-1-5-18" {
		base := os.Getenv("LOCALAPPDATA")
		if !filepath.IsAbs(base) {
			return errors.New("invalid WinGet user cache location")
		}
		p.State = filepath.Join(base, "PatchplanTUF", p.Profile, p.Target)
	}
	return nil
}

func replaceFile(src, dest string) error {
	a, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(dest)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(a, b, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// Reject permissive or unfamiliar ACLs on the trust files and their dedicated directory.
// The administrator must additionally protect parent delete-child rights.
func safeACL(path string, allowUser bool) error {
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	allowed := func(s *windows.SID) bool {
		id := s.String()
		return id == "S-1-5-18" || id == "S-1-5-32-544" || (allowUser && id == user.User.Sid.String())
	}
	if !allowed(owner) {
		return errors.New("untrusted Windows TUF owner")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return errors.New("missing Windows TUF DACL")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e = windows.GetAce(acl, i, &ace); e != nil {
			return e
		}
		if ace.Header.AceFlags&0x08 != 0 {
			continue
		} // inherit-only
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported Windows TUF ACL entry")
		}
		if uint32(ace.Mask)&0x500d0156 != 0 && !allowed((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return errors.New("Windows TUF path is writable by an untrusted principal")
		}
	}
	return nil
}
func protectedTrust(path string) error {
	if e := protected(path, false); e != nil {
		return e
	}
	if e := safeACL(filepath.Dir(path), false); e != nil {
		return e
	}
	return safeACL(path, false)
}
