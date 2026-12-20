package main

import (
	"os"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/runner"
)

func main() {
	os.Exit(runner.Run(os.Args[1:], config.BuildInfo{
		Version: Version, CommitID: CommitID, BuildEpoch: BuildEpoch,
		OfficialSite: OfficialSite, ProjectName: ProjectName, ProjectOrg: ProjectOrg, InternalName: InternalName,
	}))
}
