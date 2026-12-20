package auth

import "testing"

func TestAdminGroupDecision(t *testing.T) {
	for _, test := range []struct {
		name        string
		groups      []string
		adminGroups []string
		want        bool
	}{
		{name: "matching group grants admin", groups: []string{"staff", "operators"}, adminGroups: []string{"operators"}, want: true},
		{name: "no match does not grant admin", groups: []string{"staff"}, adminGroups: []string{"operators"}},
		{name: "matching is exact", groups: []string{"Operators"}, adminGroups: []string{"operators"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := AdminGroupDecision(test.groups, test.adminGroups); got != test.want {
				t.Fatalf("AdminGroupDecision() = %t, want %t", got, test.want)
			}
		})
	}
}
