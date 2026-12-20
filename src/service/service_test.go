package service

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/config"
)

func TestServiceTemplatesKeepInternalIdentityAndPrivilegedStartup(t *testing.T) {
	cfg := config.ServerConfig{
		BinaryName: "casanon",
		ConfigDir:  "/etc/webappsgo/casanon",
		DataDir:    "/var/lib/webappsgo/casanon",
		CacheDir:   "/var/cache/webappsgo/casanon",
		LogDir:     "/var/log/webappsgo/casanon",
		BackupDir:  "/mnt/Backups/webappsgo/casanon",
		PIDFile:    "/var/run/webappsgo/casanon/casanon.pid",
	}
	m := manager{cfg: cfg, bin: "/usr/local/bin/casanon"}
	templates := map[string]string{
		"systemd": m.systemdTemplate(),
		"openrc":  m.openrcTemplate(),
		"sysv":    m.sysvTemplate(),
		"runit":   m.runitTemplate(),
		"s6":      m.s6Template(),
		"rc.d":    m.rcdTemplate(),
		"launchd": m.launchdTemplate(),
	}
	for name, template := range templates {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(template, m.bin) {
				t.Fatalf("%s template does not use the current binary path", name)
			}
			if !strings.Contains(strings.ToLower(template), serviceName) {
				t.Fatalf("%s template does not use the stable service identity", name)
			}
		})
	}
	if strings.Contains(m.systemdTemplate(), "User=") {
		t.Fatal("system service definition must start privileged and drop in-process")
	}
}

type serviceErrorWriter struct{}

func (serviceErrorWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestServiceConfirmationAndExitCodeContracts(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  error
	}{
		{name: "yes", input: "YES\n"},
		{name: "no", input: "no\n", want: errors.New("service uninstall cancelled")},
		{name: "empty EOF", input: "", want: errors.New("service uninstall cancelled")},
	} {
		t.Run("uninstall/"+test.name, func(t *testing.T) {
			err := confirmUninstall(strings.NewReader(test.input), io.Discard)
			if (err == nil) != (test.want == nil) {
				t.Fatalf("confirmUninstall error = %v, want error %v", err, test.want)
			}
		})
	}
	for _, test := range []struct {
		input string
		want  bool
	}{{input: "", want: true}, {input: "n\n", want: false}, {input: "no\n", want: false}, {input: "yes\n", want: true}} {
		got, err := confirmSystemInstall(strings.NewReader(test.input), io.Discard)
		if err != nil || got != test.want {
			t.Errorf("confirmSystemInstall(%q) = %t, %v; want %t", test.input, got, err, test.want)
		}
	}
	for _, test := range []struct {
		err  error
		want int
	}{{ErrRestartRequested, 75}, {ErrUsage, 2}, {ErrPermission, 77}, {ErrUnavailable, 69}, {errors.New("other"), 1}, {nil, 1}} {
		if got := ExitCode(test.err); got != test.want {
			t.Errorf("ExitCode(%v) = %d, want %d", test.err, got, test.want)
		}
	}
	if err := Run(config.ServerConfig{Service: "unsupported", BinaryName: "casanon"}, nil, strings.NewReader(""), io.Discard); !errors.Is(err, ErrUsage) {
		t.Fatalf("Run with unsupported action error = %v, want ErrUsage", err)
	}
	if _, err := confirmSystemInstall(strings.NewReader(""), serviceErrorWriter{}); err == nil {
		t.Fatal("confirmSystemInstall ignored output writer failure")
	}
	if err := confirmUninstall(strings.NewReader("y"), serviceErrorWriter{}); err == nil {
		t.Fatal("confirmUninstall ignored output writer failure")
	}
}

func TestServiceTemplatesUseConfiguredProjectIdentity(t *testing.T) {
	cfg := config.ServerConfig{
		ProjectName: "gateway", ProjectOrg: "exampleorg", InternalName: "GatewaySvc",
		ConfigDir: "/etc/exampleorg/gateway", DataDir: "/var/lib/exampleorg/gateway",
		CacheDir: "/var/cache/exampleorg/gateway", LogDir: "/var/log/exampleorg/gateway",
		BackupDir: "/mnt/Backups/exampleorg/gateway", PIDFile: "/var/run/exampleorg/gateway/GatewaySvc.pid",
	}
	m := manager{cfg: cfg, bin: "/usr/local/bin/gateway"}
	for name, contents := range map[string]string{
		"systemd": m.systemdTemplate(), "openrc": m.openrcTemplate(),
		"sysv": m.sysvTemplate(), "rc.d": m.rcdTemplate(), "launchd": m.launchdTemplate(),
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(contents, "gateway") {
				t.Fatalf("%s template omits project identity: %s", name, contents)
			}
			if strings.Contains(contents, "webappsgo-casanon") || strings.Contains(contents, "Casanon service") {
				t.Fatalf("%s template contains a fixed project identity: %s", name, contents)
			}
		})
	}
	home, err := serviceAccountHome(cfg)
	if err != nil || home != cfg.DataDir {
		t.Fatalf("service account home = %q, %v", home, err)
	}
}

func TestInitTemplatesUseSupervisorPIDAndPreservePrivilegeDrop(t *testing.T) {
	cfg := config.ServerConfig{
		InternalName: "gateway", ProjectName: "gateway", ProjectOrg: "exampleorg",
		ConfigDir: "/etc/exampleorg/gateway", DataDir: "/var/lib/exampleorg/gateway",
		CacheDir: "/var/cache/exampleorg/gateway", LogDir: "/var/log/exampleorg/gateway",
		BackupDir: "/var/backups/exampleorg/gateway",
		PIDFile:   "/var/run/exampleorg/gateway/gateway.pid",
	}
	m := manager{cfg: cfg, bin: "/usr/local/bin/gateway"}
	const managerPID = "/var/run/exampleorg-gateway.pid"
	if got := servicePIDFile(cfg); got != cfg.PIDFile {
		t.Fatalf("server PID file = %q, want %q", got, cfg.PIDFile)
	}
	if got := serviceManagerPIDFile(cfg); got != managerPID {
		t.Fatalf("supervisor PID file = %q, want %q", got, managerPID)
	}
	for name, template := range map[string]string{
		"openrc": m.openrcTemplate(),
		"sysv":   m.sysvTemplate(),
		"rc.d":   m.rcdTemplate(),
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(template, managerPID) {
				t.Fatalf("%s template does not use its separate supervisor PID: %s", name, template)
			}
			if strings.Contains(template, cfg.PIDFile) {
				t.Fatalf("%s template reuses the server PID file: %s", name, template)
			}
		})
	}
	if strings.Contains(m.sysvTemplate(), "--chuid") {
		t.Fatal("SysVinit must start privileged so startup can bind ports before dropping privileges")
	}
	openrc := m.openrcTemplate()
	if !strings.Contains(openrc, `retry="TERM/60/KILL/10"`) {
		t.Fatal("OpenRC stop window does not allow graceful shutdown before force-kill")
	}
	for _, path := range []string{"/var/run/exampleorg", "/var/run/exampleorg/gateway", "/var/log/exampleorg", "/var/log/exampleorg/gateway"} {
		if !strings.Contains(openrc, path) {
			t.Errorf("OpenRC start_pre does not create %q", path)
		}
	}
}

func TestRepairPrivateTreeSetsModesWithoutFollowingNestedSymlinks(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	nested := filepath.Join(private, "nested")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(nested, "secret")
	if err := os.WriteFile(file, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(root, "external")
	if err := os.WriteFile(external, []byte("external"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(private, "linked")
	if err := os.Symlink(external, link); err != nil {
		t.Fatal(err)
	}
	if err := repairPrivateTree(private); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{private, nested} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0700 {
			t.Errorf("directory %s mode = %04o, want 0700", path, info.Mode().Perm())
		}
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("private file mode = %04o, want 0600", info.Mode().Perm())
	}
	info, err = os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Errorf("nested symlink target mode = %04o, want unchanged 0644", info.Mode().Perm())
	}
}

func TestServiceAccountHomeUsesAbsoluteDataDirectory(t *testing.T) {
	cfg := config.ServerConfig{DataDir: "/var/lib/webappsgo/casanon"}
	home, err := serviceAccountHome(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if home != "/var/lib/webappsgo/casanon" {
		t.Fatalf("service account home = %q, want normalized data directory", home)
	}
	if _, err := serviceAccountHome(config.ServerConfig{DataDir: "relative/data"}); err == nil {
		t.Fatal("relative service account home was accepted")
	}
	if _, err := serviceAccountHome(config.ServerConfig{DataDir: "/var/lib/../etc"}); err == nil {
		t.Fatal("traversing service account home was accepted")
	}
}

func TestUserSystemdServiceUsesUserUnitPathAndNoPrivilegedPreStart(t *testing.T) {
	m := manager{kind: "systemd", cfg: config.ServerConfig{ConfigDir: "/home/operator/.config/webappsgo/casanon", DataDir: "/home/operator/.local/share/webappsgo/casanon", CacheDir: "/home/operator/.cache/webappsgo/casanon", LogDir: "/home/operator/.local/log/webappsgo/casanon", BackupDir: "/home/operator/.local/share/Backups/webappsgo/casanon"}, bin: "/home/operator/bin/casanon", user: true}
	template := m.systemdTemplate()
	if strings.Contains(template, "ExecStartPre=+") || strings.Contains(template, "ProtectSystem=") {
		t.Fatal("user service contains privileged system-service directives")
	}
	if !strings.Contains(serviceFile(m), ".config/systemd/user/casanon.service") {
		t.Fatalf("user unit path = %q", serviceFile(m))
	}
}

func TestSystemdServiceOmitsRelativeWritablePaths(t *testing.T) {
	template := (manager{cfg: config.ServerConfig{}, bin: "/usr/local/bin/casanon"}).systemdTemplate()
	if strings.Contains(template, "ReadWritePaths=-.") || strings.Contains(template, "install -d -m 0755 \".\"") {
		t.Fatalf("systemd unit contains a relative path: %s", template)
	}
}

func TestServiceHelpIncludesDetectedStateLabels(t *testing.T) {
	var output bytes.Buffer
	if err := PrintHelp(&output, config.ServerConfig{BinaryName: "casanon"}); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"Service management commands:", "Current status:", "Service:", "State:", "Auto-start:"} {
		if !strings.Contains(output.String(), label) {
			t.Errorf("service help lacks %q", label)
		}
	}
}

func TestSupervisorDefinitionsAndEnableLinksUseScopedPaths(t *testing.T) {
	root := t.TempDir()
	for _, kind := range []string{"runit", "s6"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(root, kind, "casanon")
			m := manager{kind: kind, cfg: config.ServerConfig{LogDir: "/var/log/casanon service"}}
			if err := m.writeSupervisorDefinition(path); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{filepath.Join(path, "run"), filepath.Join(path, "log", "run")} {
				info, err := os.Stat(file)
				if err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS != "windows" && info.Mode().Perm() != 0755 {
					t.Errorf("supervisor script mode = %04o", info.Mode().Perm())
				}
			}
			if kind == "runit" {
				if info, err := os.Stat(filepath.Join(path, "supervise")); err != nil || !info.IsDir() {
					t.Fatalf("runit supervise directory = %v, %v", info, err)
				}
			}
			if runtime.GOOS != "windows" {
				if err := ensureServiceLink(path, filepath.Join(root, kind+"-enabled")); err != nil {
					t.Fatal(err)
				}
				if err := ensureServiceLink(path, filepath.Join(root, kind+"-enabled")); err != nil {
					t.Fatalf("existing matching service link: %v", err)
				}
			}
		})
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(root, "different-target")
	if err := os.Symlink("somewhere-else", link); err != nil {
		t.Fatal(err)
	}
	if err := ensureServiceLink("expected-target", link); err == nil {
		t.Fatal("service link to another definition was accepted")
	}
	regular := filepath.Join(root, "regular-file")
	if err := os.WriteFile(regular, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureServiceLink("expected-target", regular); err == nil {
		t.Fatal("regular file was accepted as a service symlink")
	}
}

func TestInstallBinaryCopiesAtomicallyAndRefusesSymlinks(t *testing.T) {
	current, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := installBinary(current); err != nil {
		t.Fatalf("installBinary(current binary): %v", err)
	}
	target := filepath.Join(t.TempDir(), "bin", "casanon")
	if err := installBinary(target); err != nil {
		t.Fatalf("installBinary(temp target): %v", err)
	}
	installed, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if installed.Size() != source.Size() || runtime.GOOS != "windows" && installed.Mode().Perm() != 0755 {
		t.Fatalf("installed binary metadata = size %d mode %04o", installed.Size(), installed.Mode().Perm())
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(t.TempDir(), "casanon")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := installBinary(link); err == nil || !strings.Contains(err.Error(), "refusing to replace symlink") {
		t.Fatalf("installBinary(symlink) error = %v", err)
	}
}

func TestExtractSupervisorPIDAndShellQuoting(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"run: service (pid 1423) uptime 3s", "1423"},
		{"run: service (PID: 42)", "42"},
		{"run: service (pid invalid)", ""},
		{"down: service", ""},
	} {
		if got := extractPID(test.input); got != test.want {
			t.Errorf("extractPID(%q) = %q, want %q", test.input, got, test.want)
		}
	}
	if got := shellCommand("/usr/local/bin/casanon", []string{"--config", "/etc/casanon path", "it's"}); !strings.Contains(got, `'/etc/casanon path'`) || !strings.Contains(got, `it'\''s`) {
		t.Fatalf("shell command does not quote arguments: %s", got)
	}
}

func TestServiceFlagsOmitUnsetDirectoriesAndDisableDaemonization(t *testing.T) {
	got := serviceFlags(config.ServerConfig{
		ConfigDir: "/etc/casanon", DataDir: "/var/lib/casanon", PIDFile: "/run/casanon.pid",
	})
	want := []string{"--config", "/etc/casanon", "--data", "/var/lib/casanon", "--daemon=false"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("serviceFlags() = %#v, want %#v", got, want)
	}
}

func TestExternalDatabaseDirectoryIsPreparedAndAllowedBySystemd(t *testing.T) {
	cfg := config.ServerConfig{
		ConfigDir: "/etc/casanon", DataDir: "/var/lib/casanon",
		DatabaseDir: "/srv/casanon-db", CacheDir: "/var/cache/casanon",
		LogDir: "/var/log/casanon", BackupDir: "/mnt/backups/casanon",
	}
	paths := serviceManagedPaths(cfg)
	found := false
	for _, path := range paths {
		if path == cfg.DatabaseDir {
			found = true
		}
	}
	if !found {
		t.Fatal("service managed paths omit the external database directory")
	}
	template := (manager{kind: "systemd", cfg: cfg, bin: "/usr/local/bin/casanon"}).systemdTemplate()
	for _, expected := range []string{
		"[Service]\nType=simple\nEnvironment=DATABASE_DIR=\"/srv/casanon-db\"",
		"ExecStartPre=+/usr/bin/install -d -m 0755",
		"ReadWritePaths=-/srv/casanon-db",
	} {
		if !strings.Contains(template, expected) {
			t.Errorf("systemd service omits %q: %s", expected, template)
		}
	}
	serviceTemplates := map[string]string{
		"openrc":  (manager{cfg: cfg, bin: "/usr/local/bin/casanon"}).openrcTemplate(),
		"sysv":    (manager{cfg: cfg, bin: "/usr/local/bin/casanon"}).sysvTemplate(),
		"runit":   (manager{cfg: cfg, bin: "/usr/local/bin/casanon"}).runitTemplate(),
		"s6":      (manager{cfg: cfg, bin: "/usr/local/bin/casanon"}).s6Template(),
		"rc.d":    (manager{cfg: cfg, bin: "/usr/local/bin/casanon"}).rcdTemplate(),
		"launchd": (manager{cfg: cfg, bin: "/usr/local/bin/casanon", user: true}).launchdTemplate(),
	}
	expectedEnvironment := map[string]string{
		"openrc":  "export DATABASE_DIR='/srv/casanon-db'",
		"sysv":    "export DATABASE_DIR='/srv/casanon-db'",
		"runit":   "env DATABASE_DIR='/srv/casanon-db'",
		"s6":      "env DATABASE_DIR='/srv/casanon-db'",
		"rc.d":    "export DATABASE_DIR='/srv/casanon-db'",
		"launchd": "<key>DATABASE_DIR</key><string>/srv/casanon-db</string>",
	}
	for kind, serviceTemplate := range serviceTemplates {
		if !strings.Contains(serviceTemplate, expectedEnvironment[kind]) {
			t.Errorf("%s service omits DATABASE_DIR assignment %q: %s", kind, expectedEnvironment[kind], serviceTemplate)
		}
	}
}

func TestServiceCommandQuotingPreservesSystemdAndWindowsArguments(t *testing.T) {
	if got, want := systemdQuote(`C:\Program Files\100% "gateway"`), `"C:\\Program Files\\100%% \"gateway\""`; got != want {
		t.Fatalf("systemdQuote() = %q, want %q", got, want)
	}
	for _, test := range []struct{ input, want string }{
		{input: "simple", want: "simple"},
		{input: `C:\Program Files\casanon.exe`, want: `"C:\Program Files\casanon.exe"`},
		{input: `say"hello`, want: `"say\"hello"`},
		{input: `trailing\\`, want: `trailing\\`},
	} {
		if got := windowsQuote(test.input); got != test.want {
			t.Errorf("windowsQuote(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestWindowsUserTaskCommandPersistsDatabaseDirectory(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config with spaces")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	databaseDir := `C:\Users\Operator\AppData\100% Data\casanon\db`
	service := manager{
		cfg:  config.ServerConfig{ConfigDir: configDir, DataDir: `C:\Users\Operator\AppData\casanon\data`, DatabaseDir: databaseDir},
		bin:  `C:\Program Files\Casanon\casanon.exe`,
		user: true,
	}
	command, err := service.windowsUserTaskCommand()
	if err != nil {
		t.Fatalf("windowsUserTaskCommand() error = %v", err)
	}
	wantCommand := `cmd.exe /d /s /c ""` + filepath.Join(configDir, "casanon-service.cmd") + `""`
	if command != wantCommand {
		t.Fatalf("Windows task command = %q, want %q", command, wantCommand)
	}
	launcher, err := os.ReadFile(filepath.Join(configDir, "casanon-service.cmd"))
	if err != nil {
		t.Fatalf("read Windows service launcher: %v", err)
	}
	for _, expected := range []string{
		"setlocal DisableDelayedExpansion",
		`set "DATABASE_DIR=C:\Users\Operator\AppData\100%% Data\casanon\db"`,
		`"C:\Program Files\Casanon\casanon.exe"`,
	} {
		if !strings.Contains(string(launcher), expected) {
			t.Errorf("Windows service launcher omits %q: %s", expected, launcher)
		}
	}
	if info, err := os.Stat(filepath.Join(configDir, "casanon-service.cmd")); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0600 {
		t.Errorf("Windows service launcher mode = %o, want 600", info.Mode().Perm())
	}
}

func TestUserSystemdManagerUsesScopedServiceDefinitionAndCommands(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "systemctl.log")
	systemctl := filepath.Join(binDir, "systemctl")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\nif [ \"$2\" = show ]; then printf 'active\\nenabled\\n4242\\n'; fi\n"
	if err := os.WriteFile(systemctl, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	t.Setenv("PATH", binDir)
	t.Setenv("SYSTEMCTL_LOG", logPath)
	cfg := config.ServerConfig{
		InternalName: "casanon", ProjectName: "Casanon", ProjectOrg: "webappsgo",
		BinaryName: "casanon", ConfigDir: filepath.Join(root, "config"),
		DataDir: filepath.Join(root, "data"), CacheDir: filepath.Join(root, "cache"),
		LogDir: filepath.Join(root, "logs"), BackupDir: filepath.Join(root, "backups"),
		PIDFile: filepath.Join(root, "run", "casanon.pid"),
	}
	manager := manager{kind: "systemd", user: true, cfg: cfg, bin: filepath.Join(root, "casanon")}
	var output bytes.Buffer
	if err := manager.install(&output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Installed and started") {
		t.Fatalf("install output = %q", output.String())
	}
	installed, running, enabled, pid := manager.status()
	if !installed || !running || !enabled || pid != "4242" {
		t.Fatalf("user systemd status = %t %t %t %q", installed, running, enabled, pid)
	}
	for _, operation := range []func() error{manager.start, manager.stop, manager.restart, manager.reload, manager.enable, manager.disable} {
		if err := operation(); err != nil {
			t.Fatal(err)
		}
	}
	commands, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"--user daemon-reload", "--user enable casanon", "--user start casanon", "--user stop casanon", "--user restart casanon", "--user disable casanon"} {
		if !strings.Contains(string(commands), expected) {
			t.Errorf("systemctl commands omit %q: %s", expected, commands)
		}
	}
	if err := manager.remove(); err != nil {
		t.Fatal(err)
	}
}

func TestServiceIdentityDefaultsAndDerivedPaths(t *testing.T) {
	defaults := config.ServerConfig{}
	if internal, project, org := serviceIdentityNames(defaults); internal != "casanon" || project != "casanon" || org != "webappsgo" {
		t.Fatalf("default service identity = %q, %q, %q", internal, project, org)
	}
	custom := config.ServerConfig{InternalName: "GatewaySvc", ProjectName: "gateway", ProjectOrg: "exampleorg"}
	if got := accountName(custom); got != "gatewaysvc" {
		t.Fatalf("accountName() = %q", got)
	}
	if got, want := servicePIDFile(custom), filepath.Join("/var/run", "exampleorg", "GatewaySvc", "GatewaySvc.pid"); got != want {
		t.Errorf("servicePIDFile() = %q, want %q", got, want)
	}
	if got := plistNameFor(custom); got != "io.github.exampleorg.GatewaySvc" {
		t.Errorf("plistNameFor() = %q", got)
	}
}
