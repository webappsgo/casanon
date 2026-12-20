package main

import (
	"strconv"
	"time"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
	ProjectName  = "casanon"
	ProjectOrg   = "webappsgo"
	InternalName = "casanon"
)

func init() {
	epoch, err := strconv.ParseInt(BuildEpoch, 10, 64)
	if err == nil && epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04:05Z")
	}
}
