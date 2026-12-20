package runner

import (
	"testing"

	"github.com/webappsgo/casanon/src/config"
)

func TestRunInformationAndUsageCommands(t *testing.T) {
	info := config.BuildInfo{Version: "1.2.3", CommitID: "test", ProjectName: "casanon", ProjectOrg: "webappsgo", InternalName: "casanon"}
	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "version", args: []string{"--version"}, want: 0},
		{name: "invalid flag", args: []string{"--invalid-flag"}, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := Run(test.args, info); got != test.want {
				t.Fatalf("Run(%v) = %d, want %d", test.args, got, test.want)
			}
		})
	}
}
