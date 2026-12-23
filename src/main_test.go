package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/runner"
)

func run(args []string) int {
	return runner.Run(args, config.BuildInfo{
		Version: Version, CommitID: CommitID, BuildEpoch: BuildEpoch,
		OfficialSite: OfficialSite, ProjectName: ProjectName, ProjectOrg: ProjectOrg, InternalName: InternalName,
	})
}

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	old := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = write
	code := fn()
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = old
	var output bytes.Buffer
	if _, err := io.Copy(&output, read); err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	return code, output.String()
}

func TestRunHelpAndVersion(t *testing.T) {
	code, output := captureStdout(t, func() int { return run([]string{"--help"}) })
	if code != 0 || !strings.Contains(output, "Server configuration") {
		t.Fatalf("help result = %d, output %q", code, output)
	}
	code, output = captureStdout(t, func() int { return run([]string{"--version"}) })
	if code != 0 || !strings.Contains(output, Version) || !strings.Contains(output, CommitID) || !strings.Contains(output, "Built: ") || !strings.Contains(output, "Go: ") || !strings.Contains(output, "OS/Arch: ") {
		t.Fatalf("version result = %d, output %q", code, output)
	}
}

func TestRunBadFlagUsesUsageExitCode(t *testing.T) {
	old := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	code := run([]string{"--config", t.TempDir(), "--port", "not-a-port"})
	_ = write.Close()
	os.Stderr = old
	var output bytes.Buffer
	if _, err := io.Copy(&output, read); err != nil {
		t.Fatal(err)
	}
	_ = read.Close()
	if code != 2 || !strings.Contains(output.String(), "usage error") {
		t.Fatalf("bad flag result = %d, stderr %q", code, output.String())
	}
}

func TestReleaseSourceArchivesExcludePersonalAIState(t *testing.T) {
	requiredExclusions := []string{
		".claude/settings.local.json", ".claude/*.lock", ".claude/backups", ".claude/cache",
		".claude/history.jsonl", ".cursor/settings.json", ".windsurf/settings.json",
		"CLAUDE.local.md", "./volumes",
	}
	archiveFiles := map[string]int{
		"Makefile":                      1,
		".github/workflows/release.yml": 1, ".github/workflows/beta.yml": 1, ".github/workflows/devel.yml": 1,
		".gitea/workflows/release.yml": 1, ".gitea/workflows/beta.yml": 1, ".gitea/workflows/devel.yml": 1,
		".forgejo/workflows/release.yml": 1, ".forgejo/workflows/beta.yml": 1, ".forgejo/workflows/devel.yml": 1,
		".gitlab-ci.yml": 3, "Jenkinsfile": 3,
	}
	for filePath, wantCommands := range archiveFiles {
		contents, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(filePath)))
		if err != nil {
			t.Fatalf("read source archive recipe %s: %v", filePath, err)
		}
		commands := releaseArchiveCommands(string(contents))
		if len(commands) != wantCommands {
			t.Errorf("%s has %d source archive commands, want %d", filePath, len(commands), wantCommands)
		}
		for index, command := range commands {
			for _, exclusion := range requiredExclusions {
				if !strings.Contains(command, exclusion) {
					t.Errorf("%s archive command %d does not exclude %q", filePath, index+1, exclusion)
				}
			}
		}
	}
}

func releaseArchiveCommands(contents string) []string {
	lines := strings.Split(contents, "\n")
	var commands []string
	for start, line := range lines {
		if !strings.Contains(line, "tar --exclude") {
			continue
		}
		var command strings.Builder
		for index := start; index < len(lines); index++ {
			command.WriteString(lines[index])
			command.WriteByte('\n')
			if strings.Contains(lines[index], "-czf") && strings.Contains(lines[index], "source.tar.gz") {
				commands = append(commands, command.String())
				break
			}
		}
	}
	return commands
}
