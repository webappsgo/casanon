package main

import (
	"errors"
	"fmt"
)

const (
	credentialAccessAllowedACE = 0
	credentialAccessDeniedACE = 1
)

var errUnsafeCredentialPermissions = errors.New("unsafe permissions")

type credentialACE struct {
	typeID uint8
	sid    string
}

func validateCredentialACL(aces []credentialACE, currentUserSID string) error {
	if currentUserSID == "" {
		return fmt.Errorf("%w: current user identity is unavailable", errUnsafeCredentialPermissions)
	}
	allowed := map[string]struct{}{
		currentUserSID: {},
		"S-1-5-18":     {},
		"S-1-5-32-544": {},
	}
	for _, ace := range aces {
		switch ace.typeID {
		case credentialAccessDeniedACE:
			continue
		case credentialAccessAllowedACE:
			if _, ok := allowed[ace.sid]; ok {
				continue
			}
		default:
			return fmt.Errorf("%w: file ACL contains an unsupported access entry", errUnsafeCredentialPermissions)
		}
		return fmt.Errorf("%w: file ACL grants access to an unexpected principal", errUnsafeCredentialPermissions)
	}
	return nil
}
