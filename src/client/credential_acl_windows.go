//go:build windows

package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkCredentialFilePermissions(path string, _ os.FileMode) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%w; file ACL could not be verified", errUnsafeCredentialPermissions)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%w; file ACL is missing or unreadable", errUnsafeCredentialPermissions)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return fmt.Errorf("%w; current user identity could not be verified", errUnsafeCredentialPermissions)
	}
	aces := make([]credentialACE, 0, dacl.AceCount)
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var nativeACE *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &nativeACE); err != nil || nativeACE == nil {
			return fmt.Errorf("%w; file ACL could not be read", errUnsafeCredentialPermissions)
		}
		ace := credentialACE{typeID: nativeACE.Header.AceType}
		if ace.typeID == credentialAccessAllowedACE {
			ace.sid = (*windows.SID)(unsafe.Pointer(&nativeACE.SidStart)).String()
		}
		aces = append(aces, ace)
	}
	if err := validateCredentialACL(aces, user.User.Sid.String()); err != nil {
		return err
	}
	return nil
}
