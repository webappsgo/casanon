package auth

// AdminGroupDecision reports the account-level effect of a successful external
// authentication result. Session revocation is intentionally left to the caller
// because the specification does not settle existing-session behavior.
func AdminGroupDecision(groups, adminGroups []string) (granted bool) {
	for _, group := range groups {
		for _, mapped := range adminGroups {
			if group == mapped {
				return true
			}
		}
	}
	return false
}
