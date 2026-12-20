package service

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/common/clihelp"
	"github.com/webappsgo/casanon/src/config"
)

var serviceName = "casanon"
var serviceAccountName = "casanon"
var plistName = "io.github.webappsgo.casanon"

var ErrRestartRequested = errors.New("service restart requested")

func configureServiceIdentity(cfg config.ServerConfig) {
	serviceName, _, _ = serviceIdentityNames(cfg)
	serviceAccountName = strings.ToLower(serviceName)
	plistName = plistNameFor(cfg)
}

func serviceIdentityNames(cfg config.ServerConfig) (string, string, string) {
	internalName := cfg.InternalName
	if internalName == "" {
		internalName = "casanon"
	}
	projectName := cfg.ProjectName
	if projectName == "" {
		projectName = "casanon"
	}
	projectOrg := cfg.ProjectOrg
	if projectOrg == "" {
		projectOrg = "webappsgo"
	}
	return internalName, projectName, projectOrg
}

func accountName(cfg config.ServerConfig) string {
	internalName, _, _ := serviceIdentityNames(cfg)
	return strings.ToLower(internalName)
}

func plistNameFor(cfg config.ServerConfig) string {
	internalName, _, projectOrg := serviceIdentityNames(cfg)
	return "io.github." + projectOrg + "." + internalName
}

func servicePIDFile(cfg config.ServerConfig) string {
	if cfg.PIDFile != "" {
		return cfg.PIDFile
	}
	internalName, _, projectOrg := serviceIdentityNames(cfg)
	return filepath.Join("/var/run", projectOrg, internalName, internalName+".pid")
}

func serviceManagerPIDFile(cfg config.ServerConfig) string {
	internalName, _, projectOrg := serviceIdentityNames(cfg)
	return filepath.Join("/var/run", projectOrg+"-"+internalName+".pid")
}

func serviceAccountHome(cfg config.ServerConfig) (string, error) {
	if strings.TrimSpace(cfg.DataDir) == "" || !filepath.IsAbs(cfg.DataDir) {
		return "", errors.New("service account home must be the absolute data directory")
	}
	for _, segment := range strings.Split(filepath.ToSlash(cfg.DataDir), "/") {
		if segment == ".." {
			return "", errors.New("service account home contains path traversal")
		}
	}
	return filepath.Clean(cfg.DataDir), nil
}

var ErrUnavailable = errors.New("service manager unavailable")
var ErrPermission = errors.New("service action requires elevated privileges")
var ErrUsage = errors.New("unknown service command")

var reservedServiceIDs = map[int]bool{
	65534: true,
	999:   true, 998: true, 997: true, 996: true, 995: true, 994: true, 993: true,
	992: true, 991: true, 990: true, 989: true, 988: true, 987: true, 986: true,
	985: true, 984: true, 983: true, 982: true, 981: true, 980: true,
	101: true, 102: true, 103: true, 104: true, 105: true, 106: true,
	107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

type manager struct {
	kind string
	user bool
	cfg  config.ServerConfig
	unit string
	bin  string
}

func Run(cfg config.ServerConfig, args []string, input io.Reader, output io.Writer) error {
	configureServiceIdentity(cfg)
	if cfg.Service == "--help" || cfg.Service == "help" {
		return PrintHelp(output, cfg)
	}
	valid := map[string]bool{"start": true, "stop": true, "restart": true, "reload": true, "--install": true, "--uninstall": true, "--disable": true}
	if !valid[cfg.Service] {
		return fmt.Errorf("%w: %q; run %s --service --help", ErrUsage, cfg.Service, cfg.BinaryName)
	}
	m, err := detect(cfg)
	if err != nil {
		return err
	}
	if cfg.Service == "--install" {
		if !isElevated() {
			if canEscalate() {
				if accepted, promptErr := confirmSystemInstall(input, output); promptErr != nil {
					return promptErr
				} else if accepted {
					if err := escalate(args); err == nil {
						return nil
					}
				}
			}
			m.user = true
			if m.kind != "systemd" && m.kind != "launchd" && m.kind != "windows" {
				return fmt.Errorf("%w: user services are unavailable for %s", ErrUnavailable, m.kind)
			}
		}
		if !m.user {
			m.bin = installedBinaryPath(m.bin, m.cfg)
			if err := installBinary(m.bin); err != nil {
				return err
			}
		}
		return m.install(output)
	}
	if !isElevated() {
		userManager := m
		userManager.user = true
		if installed, _, _, _ := userManager.status(); installed {
			m = userManager
		} else if installed, _, _, _ := m.status(); installed {
			return fmt.Errorf("%w: managing a system service", ErrPermission)
		} else {
			return fmt.Errorf("%w: no service is installed", ErrUnavailable)
		}
	}
	if cfg.Service == "--uninstall" && !m.user {
		m.bin = installedBinaryPath(m.bin, m.cfg)
	}
	switch cfg.Service {
	case "start":
		return m.start()
	case "stop":
		return m.stop()
	case "restart":
		return m.restart()
	case "reload":
		return m.reload()
	case "--disable":
		installed, _, enabled, _ := m.status()
		if !installed {
			return fmt.Errorf("%w: no service is installed", ErrUnavailable)
		}
		if err := m.stopIfRunning(); err != nil {
			return err
		}
		if !enabled {
			return nil
		}
		return m.disable()
	case "--uninstall":
		if err := confirmUninstall(input, output); err != nil {
			return err
		}
		if err := m.stopIfRunning(); err != nil {
			return err
		}
		if err := m.disableIfEnabled(); err != nil {
			return err
		}
		if err := m.remove(); err != nil {
			return err
		}
		for _, path := range append(serviceManagedPaths(cfg), cfg.PIDFile) {
			if path == "" {
				continue
			}
			if err := os.RemoveAll(path); err != nil {
				return fmt.Errorf("remove %s: %w", path, err)
			}
		}
		if err := deleteServiceUser(); err != nil {
			return err
		}
		_, err := fmt.Fprintf(output, "Service uninstalled. Delete binary manually: rm %s\n", m.bin)
		return err
	}
	return nil
}

func (m manager) stopIfRunning() error {
	_, running, _, _ := m.status()
	if !running {
		return nil
	}
	return m.stop()
}

func (m manager) disableIfEnabled() error {
	_, _, enabled, _ := m.status()
	if !enabled {
		return nil
	}
	return m.disable()
}

func ExitCode(err error) int {
	switch {
	case errors.Is(err, ErrRestartRequested):
		return 75
	case errors.Is(err, ErrUsage):
		return 2
	case errors.Is(err, ErrPermission):
		return 77
	case errors.Is(err, ErrUnavailable):
		return 69
	default:
		return 1
	}
}

func PrintHelp(output io.Writer, cfg config.ServerConfig) error {
	m, err := detect(cfg)
	if err != nil {
		m = manager{cfg: cfg}
		err = nil
	}
	if m.kind != "" && !isElevated() {
		userManager := m
		userManager.user = true
		if installed, _, _, _ := userManager.status(); installed {
			m = userManager
		}
	}
	installed, running, enabled, pid := m.status()
	state := "stopped"
	if running {
		state = "running"
	} else if installed && !enabled {
		state = "disabled"
	}
	serviceState := "not installed"
	if installed {
		serviceState = "installed"
	}
	autoStart := "disabled"
	if enabled {
		autoStart = "enabled"
	}
	if err := clihelp.Print(output, "Service management commands:", "", clihelp.Section{Items: []clihelp.Item{
		{Name: "start", Description: "Start the service"},
		{Name: "stop", Description: "Stop the service"},
		{Name: "restart", Description: "Restart the service"},
		{Name: "reload", Description: "Reload service manager configuration"},
		{Name: "--install", Description: "Install, enable, and start service"},
		{Name: "--disable", Description: "Stop and disable service (keeps data)"},
		{Name: "--uninstall", Description: "Stop, disable, and remove everything (keeps binary)"},
	}}); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "\nCurrent status:"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(output, "  Service:    %s\n  State:      %s\n  Auto-start: %s\n", serviceState, state, autoStart); err != nil {
		return err
	}
	if running && pid != "" {
		_, err = fmt.Fprintf(output, "  PID:        %s\n", pid)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, "\nExit codes:\n  2  Usage error\n  69 Service manager unavailable or no service installed\n  77 Permission denied for a system service\n  78 Invalid or inaccessible configuration paths")
	return err
}

func confirmUninstall(input io.Reader, output io.Writer) error {
	if _, err := fmt.Fprintln(output, "This will delete ALL data, configs, and the system user. Continue? [y/N]"); err != nil {
		return err
	}
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if strings.ToLower(strings.TrimSpace(answer)) != "y" && strings.ToLower(strings.TrimSpace(answer)) != "yes" {
		return errors.New("service uninstall cancelled")
	}
	return nil
}

func confirmSystemInstall(input io.Reader, output io.Writer) (bool, error) {
	if _, err := fmt.Fprintln(output, "Install system service? This requires elevated privileges. [Y/n]"); err != nil {
		return false, err
	}
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return strings.ToLower(strings.TrimSpace(answer)) != "n" && strings.ToLower(strings.TrimSpace(answer)) != "no", nil
}

func canEscalate() bool {
	if runtime.GOOS == "windows" {
		session := strings.ToLower(os.Getenv("SESSIONNAME"))
		return commandExists("powershell.exe") && session != "" && session != "services"
	}
	if commandExists("sudo") && exec.Command("sudo", "-n", "true").Run() == nil {
		return true
	}
	if current, err := user.Current(); err == nil {
		if groups, err := current.GroupIds(); err == nil {
			for _, id := range groups {
				group, lookupErr := user.LookupGroupId(id)
				if lookupErr == nil && (group.Name == "sudo" || group.Name == "wheel" || group.Name == "admin") {
					return true
				}
			}
		}
	}
	if commandExists("doas") && (exec.Command("doas", "-n", "true").Run() == nil || exec.Command("doas", "-C", "/etc/doas.conf", "true").Run() == nil) {
		return true
	}
	return runtime.GOOS == "linux" && commandExists("pkexec") && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
}

func escalate(args []string) error {
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	methods := [][]string{}
	switch runtime.GOOS {
	case "windows":
		ps := "$p=Start-Process -FilePath '" + strings.ReplaceAll(bin, "'", "''") + "' -ArgumentList '" + strings.ReplaceAll(windowsArguments(args), "'", "''") + "' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
		methods = append(methods, []string{"powershell.exe", "-NoProfile", "-Command", ps}, []string{"runas.exe", "/user:Administrator", "cmd /c " + windowsCommand(bin, args)})
	case "linux":
		methods = append(methods, append([]string{"sudo", bin}, args...), append([]string{"doas", bin}, args...), append([]string{"pkexec", bin}, args...))
		if stdinIsTerminal() {
			methods = append(methods, []string{"su", "-c", shellCommand(bin, args)})
		}
	case "darwin":
		methods = append(methods, append([]string{"sudo", bin}, args...), []string{"osascript", "-e", fmt.Sprintf("do shell script %q with administrator privileges", shellCommand(bin, args))})
	default:
		methods = append(methods, append([]string{"doas", bin}, args...), append([]string{"sudo", bin}, args...))
		if stdinIsTerminal() {
			methods = append(methods, []string{"su", "-c", shellCommand(bin, args)})
		}
	}
	for _, method := range methods {
		if !commandExists(method[0]) {
			continue
		}
		cmd := exec.Command(method[0], method[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	return errors.New("elevation attempts failed")
}

func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func shellCommand(binary string, args []string) string {
	parts := append([]string{binary}, args...)
	for i, part := range parts {
		parts[i] = "'" + strings.ReplaceAll(part, "'", "'\\''") + "'"
	}
	return strings.Join(parts, " ")
}

func detect(cfg config.ServerConfig) (manager, error) {
	bin, err := os.Executable()
	if err != nil {
		return manager{}, fmt.Errorf("resolve server binary: %w", err)
	}
	m := manager{cfg: cfg, bin: bin, unit: serviceName}
	switch runtime.GOOS {
	case "windows":
		m.kind = "windows"
		return m, nil
	case "darwin":
		m.kind = "launchd"
		return m, nil
	case "freebsd", "openbsd", "netbsd":
		m.kind = "rc.d"
		return m, nil
	case "linux":
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			m.kind = "systemd"
		} else if exists("/sbin/openrc-run") && exists("/run/openrc") {
			m.kind = "openrc"
		} else if exists("/etc/runit") || commandExists("sv") {
			m.kind = "runit"
		} else if commandExists("s6-svc") && s6Running() {
			m.kind = "s6"
		} else if exists("/etc/init.d") && (commandExists("update-rc.d") || commandExists("chkconfig")) {
			m.kind = "sysv"
		} else {
			return m, fmt.Errorf("%w: no supported Linux init system detected", ErrUnavailable)
		}
		return m, nil
	default:
		return m, fmt.Errorf("%w: operating system %s", ErrUnavailable, runtime.GOOS)
	}
}

func exists(path string) bool        { _, err := os.Stat(path); return err == nil }
func commandExists(name string) bool { _, err := exec.LookPath(name); return err == nil }
func commandWorks(name string, args ...string) bool {
	return commandExists(name) && exec.Command(name, args...).Run() == nil
}

func s6Running() bool {
	return s6ScanDir() != ""
}

func isElevated() bool {
	return platformIsElevated()
}

func serviceFile(m manager) string {
	switch m.kind {
	case "systemd":
		if m.user {
			return filepath.Join(os.Getenv("HOME"), ".config/systemd/user", serviceName+".service")
		}
		return "/etc/systemd/system/" + serviceName + ".service"
	case "openrc", "sysv":
		return "/etc/init.d/" + serviceName
	case "runit":
		return "/etc/sv/" + serviceName
	case "s6":
		return "/etc/s6/sv/" + serviceName
	case "rc.d":
		return "/usr/local/etc/rc.d/" + serviceName
	case "launchd":
		if m.user {
			return filepath.Join(os.Getenv("HOME"), "Library/LaunchAgents", plistName+".plist")
		}
		return "/Library/LaunchDaemons/" + plistName + ".plist"
	default:
		return ""
	}
}

func (m manager) run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (m manager) install(output io.Writer) error {
	if !m.user {
		if err := createServiceUser(m.cfg); err != nil {
			return err
		}
	}
	for _, path := range append(serviceManagedPaths(m.cfg), filepath.Dir(m.cfg.PIDFile)) {
		if path == "" || path == "." {
			continue
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return fmt.Errorf("create service directory %s: %w", path, err)
		}
		if !m.user {
			var ownershipErr error
			if path == m.cfg.BackupDir {
				ownershipErr = chownBackupDirectory(path)
			} else {
				ownershipErr = chownTree(path)
			}
			if ownershipErr != nil {
				return fmt.Errorf("set service ownership on %s: %w", path, ownershipErr)
			}
		}
	}
	if err := m.writeDefinition(); err != nil {
		return err
	}
	if m.kind == "systemd" {
		if err := m.reload(); err != nil {
			return err
		}
	}
	if err := m.enable(); err != nil {
		return err
	}
	if err := m.start(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(output, "Installed and started %s service.\n", serviceName)
	return err
}

func installedBinaryPath(current string, cfg config.ServerConfig) string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("ProgramFiles")
		if root == "" {
			root = os.Getenv("ProgramW6432")
		}
		if root == "" {
			root = `C:\Program Files`
		}
		return filepath.Join(root, cfg.ProjectOrg, cfg.InternalName, filepath.Base(current))
	}
	return filepath.Join("/usr/local/bin", filepath.Base(current))
}

func installBinary(target string) (retErr error) {
	current, err := os.Executable()
	if err != nil {
		return err
	}
	currentAbs, currentErr := filepath.Abs(current)
	targetAbs, targetErr := filepath.Abs(target)
	if currentErr == nil && targetErr == nil && currentAbs == targetAbs {
		return nil
	}
	source, err := os.Open(current)
	if err != nil {
		return fmt.Errorf("open server binary: %w", err)
	}
	defer func() {
		if err := source.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close server binary source: %w", err))
		}
	}()
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	if existing, err := os.Lstat(target); err == nil && existing.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to replace symlink at %s", target)
	}
	temporary, err := os.CreateTemp(filepath.Dir(target), ".casanon-install-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary server binary: %w", err))
		}
	}()
	if _, err := io.Copy(temporary, source); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Chmod(0755); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, target); err != nil {
		return fmt.Errorf("install server binary at %s: %w", target, err)
	}
	return nil
}

func (m manager) writeDefinition() error {
	path := serviceFile(m)
	if m.kind == "windows" {
		return m.installWindows()
	}
	if m.kind == "runit" || m.kind == "s6" {
		return m.writeSupervisorDefinition(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var body string
	switch m.kind {
	case "systemd":
		body = m.systemdTemplate()
	case "openrc":
		body = m.openrcTemplate()
	case "sysv":
		body = m.sysvTemplate()
	case "runit":
		body = m.runitTemplate()
	case "s6":
		body = m.s6Template()
	case "rc.d":
		body = m.rcdTemplate()
	case "launchd":
		body = m.launchdTemplate()
	default:
		return fmt.Errorf("%w: %s", ErrUnavailable, m.kind)
	}
	mode := os.FileMode(0644)
	if m.kind == "openrc" || m.kind == "sysv" || m.kind == "rc.d" {
		mode = 0755
	}
	if m.user {
		mode = 0644
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		return fmt.Errorf("write service definition %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set service definition mode %s: %w", path, err)
	}
	return nil
}

func (m manager) writeSupervisorDefinition(path string) error {
	if err := os.MkdirAll(filepath.Join(path, "log"), 0755); err != nil {
		return err
	}
	if m.kind == "runit" {
		if err := os.MkdirAll(filepath.Join(path, "supervise"), 0755); err != nil {
			return err
		}
	}
	run := m.runitTemplate()
	if m.kind == "s6" {
		run = m.s6Template()
	}
	logRun := "#!/bin/sh\nexec svlogd -tt " + shellQuote(m.cfg.LogDir) + "\n"
	if m.kind == "s6" {
		logRun = "#!/bin/sh\nexec s6-log n10 s1000000 " + shellQuote(m.cfg.LogDir) + "\n"
	}
	for file, contents := range map[string]string{filepath.Join(path, "run"): run, filepath.Join(path, "log", "run"): logRun} {
		if err := os.WriteFile(file, []byte(contents), 0755); err != nil {
			return err
		}
	}
	return nil
}

func (m manager) systemdTemplate() string {
	projectName := m.cfg.ProjectName
	if projectName == "" {
		projectName = "casanon"
	}
	documentation := m.cfg.OfficialSite
	if documentation == "" && m.cfg.ProjectOrg != "" {
		documentation = "https://github.com/" + m.cfg.ProjectOrg + "/" + projectName
	}
	start := systemdCommand(m.bin, serviceFlags(m.cfg))
	paths := append(serviceManagedPaths(m.cfg), filepath.Dir(m.cfg.PIDFile), "/usr/local/bin")
	prePaths := append(serviceManagedPaths(m.cfg), filepath.Dir(m.cfg.PIDFile))
	if m.user {
		paths = serviceManagedPaths(m.cfg)
	}
	pre := "+/usr/bin/install -d -m 0755"
	for _, path := range prePaths {
		if path != "" && path != "." {
			pre += " " + systemdQuote(path)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=%s service\n", projectName)
	if documentation != "" {
		fmt.Fprintf(&b, "Documentation=%s\n", documentation)
	}
	fmt.Fprintf(&b, "After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n")
	if m.cfg.DatabaseDir != "" {
		fmt.Fprintf(&b, "Environment=DATABASE_DIR=%s\n", systemdQuote(m.cfg.DatabaseDir))
	}
	fmt.Fprintf(&b, "ExecStart=%s\nRestart=on-failure\nRestartSec=5\nStandardOutput=journal\nStandardError=journal\n", start)
	if !m.user {
		b.WriteString("ProtectSystem=true\nProtectHome=yes\nPrivateTmp=yes\n" + "ExecStartPre=" + pre + "\n")
	}
	for _, path := range paths {
		if path != "" && path != "." {
			fmt.Fprintf(&b, "ReadWritePaths=-%s\n", path)
		}
	}
	if m.user {
		b.WriteString("\n[Install]\nWantedBy=default.target\n")
	} else {
		b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	}
	return b.String()
}

func systemdQuote(value string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "%", "%%").Replace(value) + "\""
}

func serviceFlags(cfg config.ServerConfig) []string {
	flags := []string{}
	for _, pair := range [][2]string{{"--config", cfg.ConfigDir}, {"--data", cfg.DataDir}, {"--cache", cfg.CacheDir}, {"--log", cfg.LogDir}, {"--backup", cfg.BackupDir}} {
		if pair[1] != "" {
			flags = append(flags, pair[0], pair[1])
		}
	}
	flags = append(flags, "--daemon=false")
	return flags
}

func serviceManagedPaths(cfg config.ServerConfig) []string {
	return []string{cfg.ConfigDir, cfg.DataDir, cfg.DatabaseDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir}
}

func systemdCommand(binary string, args []string) string {
	parts := []string{systemdQuote(binary)}
	for _, arg := range args {
		parts = append(parts, systemdQuote(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func shellCommandArgs(args []string) string {
	quoted := make([]string, 0, len(args))
	for _, arg := range args {
		quoted = append(quoted, shellQuote(arg))
	}
	return strings.Join(quoted, " ")
}

func windowsCommand(binary string, args []string) string {
	return windowsQuote(binary) + " " + windowsArguments(args)
}

func windowsArguments(args []string) string {
	parts := make([]string, 0, len(args))
	for _, arg := range args {
		parts = append(parts, windowsQuote(arg))
	}
	return strings.Join(parts, " ")
}

func (m manager) windowsUserTaskCommand() (string, error) {
	internalName, _, _ := serviceIdentityNames(m.cfg)
	launcherPath := filepath.Join(m.cfg.ConfigDir, internalName+"-service.cmd")
	command := strings.ReplaceAll(windowsCommand(m.bin, serviceFlags(m.cfg)), "%", "%%")
	launcher := "@echo off\r\nsetlocal DisableDelayedExpansion\r\n"
	if m.cfg.DatabaseDir != "" {
		databaseDir := strings.ReplaceAll(m.cfg.DatabaseDir, "%", "%%")
		launcher += "set \"DATABASE_DIR=" + databaseDir + "\"\r\n"
	}
	launcher += command + "\r\n"
	if err := os.WriteFile(launcherPath, []byte(launcher), 0600); err != nil {
		return "", fmt.Errorf("write Windows user service launcher: %w", err)
	}
	return `cmd.exe /d /s /c ""` + launcherPath + `""`, nil
}

func windowsQuote(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\"") {
		return value
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, r := range value {
		if r == '\\' {
			backslashes++
			continue
		}
		if r == '"' {
			b.WriteString(strings.Repeat("\\", backslashes*2+1))
			b.WriteRune(r)
			backslashes = 0
			continue
		}
		b.WriteString(strings.Repeat("\\", backslashes))
		backslashes = 0
		b.WriteRune(r)
	}
	b.WriteString(strings.Repeat("\\", backslashes*2))
	b.WriteByte('"')
	return b.String()
}

func (m manager) openrcTemplate() string {
	args := shellCommandArgs(serviceFlags(m.cfg))
	name, project, projectOrg := serviceIdentityNames(m.cfg)
	account := accountName(m.cfg)
	pidFile := serviceManagerPIDFile(m.cfg)
	runDir := filepath.Join("/var/run", projectOrg, name)
	logDir := filepath.Join("/var/log", projectOrg, name)
	return "#!/sbin/openrc-run\n" + shellEnvironment(m.cfg) + "name=" + shellQuote(name) + "\ndescription=" + shellQuote(project) + "\ncommand=" + shellQuote(m.bin) + "\ncommand_args=" + shellQuote(args) + "\npidfile=" + shellQuote(pidFile) + "\ncommand_background=true\nretry=\"TERM/60/KILL/10\"\noutput_log=" + shellQuote(filepath.Join(m.cfg.LogDir, "server.log")) + "\nerror_log=" + shellQuote(filepath.Join(m.cfg.LogDir, "error.log")) + "\ndepend() { need net; after firewall; use dns logger; }\nstart_pre() { checkpath -d -m 0755 " + shellQuote(filepath.Join("/var/run", projectOrg)) + "; checkpath -d -m 0755 " + shellQuote(filepath.Join("/var/log", projectOrg)) + "; checkpath -d -m 0755 -o " + account + ":" + account + " " + shellQuote(runDir) + "; checkpath -d -m 0755 -o " + account + ":" + account + " " + shellQuote(logDir) + "; }\n"
}

func (m manager) sysvTemplate() string {
	args := shellCommandArgs(serviceFlags(m.cfg))
	name, project, _ := serviceIdentityNames(m.cfg)
	account := accountName(m.cfg)
	pidFile := serviceManagerPIDFile(m.cfg)
	return "#!/bin/sh\n### BEGIN INIT INFO\n# Provides: " + name + "\n# Required-Start: $network $remote_fs $syslog\n# Required-Stop: $network $remote_fs $syslog\n# Default-Start: 2 3 4 5\n# Default-Stop: 0 1 6\n# Short-Description: " + project + " daemon\n### END INIT INFO\n" + shellEnvironment(m.cfg) + "NAME=" + shellQuote(name) + "\nDAEMON=" + shellQuote(m.bin) + "\nDAEMON_USER=" + account + "\nPIDFILE=" + shellQuote(pidFile) + "\nLOGFILE=" + shellQuote(filepath.Join(m.cfg.LogDir, "server.log")) + "\ncase \"$1\" in\nstart) echo \"Starting $NAME...\"; mkdir -p \"$(dirname \"$LOGFILE\")\"; chown -R \"$DAEMON_USER:$DAEMON_USER\" \"$(dirname \"$LOGFILE\")\"; start-stop-daemon --start --quiet --background --make-pidfile --pidfile \"$PIDFILE\" --exec \"$DAEMON\" --no-close -- " + args + " >> \"$LOGFILE\" 2>&1 ;;\nstop) echo \"Stopping $NAME...\"; start-stop-daemon --stop --quiet --pidfile \"$PIDFILE\" --retry 30; rm -f \"$PIDFILE\" ;;\nrestart) $0 stop; sleep 1; $0 start ;;\nstatus) if [ -f \"$PIDFILE\" ] && kill -0 \"$(cat \"$PIDFILE\")\" 2>/dev/null; then echo \"$NAME is running (pid $(cat \"$PIDFILE\"))\"; exit 0; else echo \"$NAME is stopped\"; exit 3; fi ;;\n*) echo \"Usage: $0 {start|stop|restart|status}\" >&2; exit 2 ;;\nesac\nexit 0\n"
}

func (m manager) runitTemplate() string {
	return "#!/bin/sh\nexec env " + shellEnvironmentArgs(m.cfg) + shellQuote(m.bin) + " " + shellCommandArgs(serviceFlags(m.cfg)) + " 2>&1\n"
}
func (m manager) s6Template() string {
	return "#!/bin/sh\nexec env " + shellEnvironmentArgs(m.cfg) + shellQuote(m.bin) + " " + shellCommandArgs(serviceFlags(m.cfg)) + " 2>&1\n"
}
func (m manager) rcdTemplate() string {
	args := shellCommandArgs(serviceFlags(m.cfg))
	name, _, _ := serviceIdentityNames(m.cfg)
	pidFile := serviceManagerPIDFile(m.cfg)
	prestart := name + "_prestart"
	commandArgs := "-P ${pidfile} -r -f " + shellQuote(m.bin) + " " + args
	_, _, projectOrg := serviceIdentityNames(m.cfg)
	runDir := filepath.Join("/var/run", projectOrg, name)
	return "#!/bin/sh\n# PROVIDE: " + name + "\n# REQUIRE: NETWORKING\n# KEYWORD: shutdown\n. /etc/rc.subr\n" + shellEnvironment(m.cfg) + "name=" + name + "\nrcvar=" + name + "_enable\npidfile=" + shellQuote(pidFile) + "\ncommand=/usr/sbin/daemon\ncommand_args=" + shellQuote(commandArgs) + "\nstart_precmd=" + prestart + "\n" + prestart + "() { install -d -m 0755 " + shellQuote(runDir) + " " + shellQuote(m.cfg.LogDir) + "; }\nload_rc_config $name\nrun_rc_command \"$1\"\n"
}

func (m manager) launchdTemplate() string {
	label := plistNameFor(m.cfg)
	stdoutPath := filepath.Join(m.cfg.LogDir, "stdout.log")
	stderrPath := filepath.Join(m.cfg.LogDir, "stderr.log")
	programArgs := append([]string{m.bin}, serviceFlags(m.cfg)...)
	var argsXML strings.Builder
	for _, arg := range programArgs {
		fmt.Fprintf(&argsXML, "<string>%s</string>", xmlEscape(arg))
	}
	environmentXML := ""
	if m.cfg.DatabaseDir != "" {
		environmentXML = "<key>EnvironmentVariables</key><dict><key>DATABASE_DIR</key><string>" + xmlEscape(m.cfg.DatabaseDir) + "</string></dict>"
	}
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>" + label + "</string><key>ProgramArguments</key><array>" + argsXML.String() + "</array>" + environmentXML + "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardOutPath</key><string>" + xmlEscape(stdoutPath) + "</string><key>StandardErrorPath</key><string>" + xmlEscape(stderrPath) + "</string></dict></plist>\n"
}

func shellEnvironment(cfg config.ServerConfig) string {
	if cfg.DatabaseDir == "" {
		return ""
	}
	return "export DATABASE_DIR=" + shellQuote(cfg.DatabaseDir) + "\n"
}

func shellEnvironmentArgs(cfg config.ServerConfig) string {
	if cfg.DatabaseDir == "" {
		return ""
	}
	return "DATABASE_DIR=" + shellQuote(cfg.DatabaseDir) + " "
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;").Replace(value)
}

func (m manager) launchdDomain() string {
	if !m.user {
		return "system"
	}
	return "gui/" + strconv.Itoa(platformUID())
}

func (m manager) scandir() string {
	if path := s6ScanDir(); path != "" {
		return path
	}
	return "/run/service"
}

func s6ScanDir() string {
	cmdlines, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, cmdline := range cmdlines {
		data, readErr := os.ReadFile(cmdline)
		if readErr != nil || !strings.Contains(string(data), "s6-svscan") {
			continue
		}
		parts := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
		if len(parts) > 1 && filepath.IsAbs(parts[len(parts)-1]) {
			return parts[len(parts)-1]
		}
	}
	if exists("/run/service") {
		return "/run/service"
	}
	return ""
}

func runitLinkDir() string {
	if exists("/var/service") {
		return "/var/service"
	}
	return "/etc/service"
}

func ensureServiceLink(target, link string) error {
	if info, err := os.Lstat(link); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("service enable path already exists and is not a symlink: %s", link)
		}
		current, readErr := os.Readlink(link)
		if readErr != nil {
			return readErr
		}
		if current == target {
			return nil
		}
		return fmt.Errorf("service enable path points to a different definition: %s", link)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Symlink(target, link)
}

func (m manager) start() error {
	switch m.kind {
	case "systemd":
		if m.user {
			return m.run("systemctl", "--user", "start", serviceName)
		}
		return m.run("systemctl", "start", serviceName)
	case "openrc":
		return m.run("rc-service", serviceName, "start")
	case "sysv":
		return m.run("/etc/init.d/"+serviceName, "start")
	case "runit":
		return m.run("sv", "up", filepath.Join(runitLinkDir(), serviceName))
	case "s6":
		return m.run("s6-svc", "-u", filepath.Join(m.scandir(), serviceName))
	case "rc.d":
		return m.run("service", serviceName, "start")
	case "launchd":
		if m.user {
			return m.run("launchctl", "load", serviceFile(m))
		}
		return m.run("launchctl", "load", serviceFile(m))
	case "windows":
		if m.user {
			return m.run("schtasks.exe", "/Run", "/TN", serviceName)
		}
		return m.run("sc.exe", "start", serviceName)
	default:
		return ErrUnavailable
	}
}

func (m manager) stop() error {
	switch m.kind {
	case "systemd":
		if m.user {
			return m.run("systemctl", "--user", "stop", serviceName)
		}
		return m.run("systemctl", "stop", serviceName)
	case "openrc":
		return m.run("rc-service", serviceName, "stop")
	case "sysv":
		return m.run("/etc/init.d/"+serviceName, "stop")
	case "runit":
		return m.run("sv", "down", filepath.Join(runitLinkDir(), serviceName))
	case "s6":
		return m.run("s6-svc", "-d", filepath.Join(m.scandir(), serviceName))
	case "rc.d":
		return m.run("service", serviceName, "stop")
	case "launchd":
		if m.user {
			return m.run("launchctl", "unload", serviceFile(m))
		}
		return m.run("launchctl", "unload", serviceFile(m))
	case "windows":
		if m.user {
			return m.run("schtasks.exe", "/End", "/TN", serviceName)
		}
		return m.run("sc.exe", "stop", serviceName)
	default:
		return ErrUnavailable
	}
}

func (m manager) restart() error {
	switch m.kind {
	case "systemd":
		if m.user {
			return m.run("systemctl", "--user", "restart", serviceName)
		}
		return m.run("systemctl", "restart", serviceName)
	case "openrc":
		return m.run("rc-service", serviceName, "restart")
	case "sysv":
		return m.run("/etc/init.d/"+serviceName, "restart")
	case "runit":
		return m.run("sv", "restart", filepath.Join(runitLinkDir(), serviceName))
	case "s6":
		return m.run("s6-svc", "-r", filepath.Join(m.scandir(), serviceName))
	case "rc.d":
		return m.run("service", serviceName, "restart")
	case "launchd":
		if err := m.stop(); err != nil {
			return err
		}
		return m.start()
	case "windows":
		if m.user {
			if err := m.stop(); err != nil {
				return err
			}
			return m.start()
		}
		if err := m.stop(); err != nil {
			return err
		}
		return m.start()
	default:
		return ErrUnavailable
	}
}

func (m manager) reload() error {
	if installed, _, _, _ := m.status(); !installed {
		return fmt.Errorf("%w: no service is installed", ErrUnavailable)
	}
	if m.kind != "systemd" {
		if _, err := fmt.Fprintf(os.Stdout, "The %s manager reads service definitions at start; the updated definition applies on the next start.\n", m.kind); err != nil {
			return err
		}
		return nil
	}
	if m.user {
		return m.run("systemctl", "--user", "daemon-reload")
	}
	return m.run("systemctl", "daemon-reload")
}

func (m manager) enable() error {
	switch m.kind {
	case "systemd":
		if m.user {
			return m.run("systemctl", "--user", "enable", serviceName)
		}
		return m.run("systemctl", "enable", serviceName)
	case "openrc":
		return m.run("rc-update", "add", serviceName, "default")
	case "sysv":
		if commandExists("update-rc.d") {
			return m.run("update-rc.d", serviceName, "defaults")
		}
		if err := m.run("chkconfig", "--add", serviceName); err != nil {
			return err
		}
		return m.run("chkconfig", serviceName, "on")
	case "runit":
		if err := os.MkdirAll(runitLinkDir(), 0755); err != nil {
			return err
		}
		return ensureServiceLink(serviceFile(m), filepath.Join(runitLinkDir(), serviceName))
	case "s6":
		if err := os.MkdirAll(m.scandir(), 0755); err != nil {
			return err
		}
		if err := ensureServiceLink(serviceFile(m), filepath.Join(m.scandir(), serviceName)); err != nil {
			return err
		}
		return m.run("s6-svscanctl", "-a", m.scandir())
	case "rc.d":
		return os.WriteFile("/etc/rc.conf.d/"+serviceName, []byte(serviceName+"_enable=\"YES\"\n"), 0644)
	case "launchd":
		return m.run("launchctl", "enable", m.launchdDomain()+"/"+plistName)
	case "windows":
		if m.user {
			command, err := m.windowsUserTaskCommand()
			if err != nil {
				return err
			}
			return m.run("schtasks.exe", "/Create", "/SC", "ONLOGON", "/TN", serviceName, "/TR", command, "/F")
		}
		return m.run("sc.exe", "config", serviceName, "start=", "auto")
	default:
		return ErrUnavailable
	}
}

func (m manager) disable() error {
	switch m.kind {
	case "systemd":
		if m.user {
			return m.run("systemctl", "--user", "disable", serviceName)
		}
		return m.run("systemctl", "disable", serviceName)
	case "openrc":
		return m.run("rc-update", "del", serviceName, "default")
	case "sysv":
		if commandExists("update-rc.d") {
			return m.run("update-rc.d", "-f", serviceName, "remove")
		}
		return m.run("chkconfig", serviceName, "off")
	case "runit":
		return os.Remove(filepath.Join(runitLinkDir(), serviceName))
	case "s6":
		if err := m.stop(); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(m.scandir(), serviceName)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return m.run("s6-svscanctl", "-a", m.scandir())
	case "rc.d":
		return os.Remove("/etc/rc.conf.d/" + serviceName)
	case "launchd":
		return m.run("launchctl", "disable", m.launchdDomain()+"/"+plistName)
	case "windows":
		if m.user {
			return m.run("schtasks.exe", "/Change", "/TN", serviceName, "/DISABLE")
		}
		return m.run("sc.exe", "config", serviceName, "start=", "demand")
	default:
		return ErrUnavailable
	}
}

func (m manager) remove() error {
	if m.kind == "windows" {
		if m.user {
			return m.run("schtasks.exe", "/Delete", "/TN", serviceName, "/F")
		}
		return m.run("sc.exe", "delete", serviceName)
	}
	if m.kind == "s6" {
		if err := os.RemoveAll(serviceFile(m)); err != nil {
			return err
		}
		return nil
	}
	if err := os.Remove(serviceFile(m)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if m.kind == "systemd" && !m.user {
		return m.run("systemctl", "daemon-reload")
	}
	return nil
}

func (m manager) status() (installed, running, enabled bool, pid string) {
	path := serviceFile(m)
	installed = m.kind == "windows" && (commandWorks("sc.exe", "query", serviceName) || m.user && commandWorks("schtasks.exe", "/Query", "/TN", serviceName)) || path != "" && exists(path)
	if !installed {
		return
	}
	switch m.kind {
	case "systemd":
		args := []string{"show", serviceName, "--property=ActiveState,UnitFileState,MainPID", "--value"}
		if m.user {
			args = append([]string{"--user"}, args...)
		}
		out, err := exec.Command("systemctl", args...).Output()
		if err == nil {
			values := strings.Fields(string(out))
			if len(values) >= 3 {
				running = values[0] == "active"
				enabled = values[1] == "enabled"
				if values[2] != "0" {
					pid = values[2]
				}
			}
		}
	case "openrc":
		out, err := exec.Command("rc-service", serviceName, "status").CombinedOutput()
		running = err == nil && !strings.Contains(strings.ToLower(string(out)), "stopped")
		enabledOut, enabledErr := exec.Command("rc-update", "show").Output()
		enabled = enabledErr == nil && strings.Contains(string(enabledOut), serviceName)
		pid = readSupervisorPID()
	case "sysv":
		_, err := exec.Command(path, "status").CombinedOutput()
		running = err == nil
		enabled = sysvEnabled()
		pid = readSupervisorPID()
	case "rc.d":
		_, err := exec.Command(path, "status").CombinedOutput()
		running = err == nil
		enabled = exists("/etc/rc.conf.d/" + serviceName)
		pid = readSupervisorPID()
	case "runit":
		out, err := exec.Command("sv", "status", filepath.Join(runitLinkDir(), serviceName)).Output()
		running = err == nil && strings.HasPrefix(string(out), "run:")
		enabled = exists(filepath.Join(runitLinkDir(), serviceName))
		pid = extractPID(string(out))
	case "s6":
		out, err := exec.Command("s6-svstat", filepath.Join(m.scandir(), serviceName)).Output()
		running = err == nil && strings.Contains(string(out), " up ")
		enabled = exists(filepath.Join(m.scandir(), serviceName))
		pid = extractPID(string(out))
	case "launchd":
		out, err := exec.Command("launchctl", "list").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if !strings.Contains(line, plistName) {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					running = fields[0] != "-"
					if running {
						pid = fields[0]
					}
				}
			}
		}
		disabledOut, disabledErr := exec.Command("launchctl", "print-disabled", m.launchdDomain()).Output()
		enabled = disabledErr == nil && !strings.Contains(string(disabledOut), plistName+" => true")
	case "windows":
		if m.user {
			out, err := exec.Command("schtasks.exe", "/Query", "/TN", serviceName, "/FO", "LIST").Output()
			running = err == nil && strings.Contains(string(out), "Running")
			enabled = err == nil && !strings.Contains(string(out), "Disabled")
		} else {
			out, err := exec.Command("sc.exe", "query", serviceName).Output()
			running = err == nil && strings.Contains(string(out), "RUNNING")
			enabled = true
			pidOut, pidErr := exec.Command("sc.exe", "queryex", serviceName).Output()
			if pidErr == nil {
				for _, line := range strings.Split(string(pidOut), "\n") {
					if strings.Contains(line, "PID") {
						fields := strings.Fields(line)
						if len(fields) > 0 {
							pid = fields[len(fields)-1]
						}
					}
				}
			}
		}
	}
	return
}

func readSupervisorPID() string {
	data, err := os.ReadFile("/var/run/webappsgo-casanon.pid")
	if err != nil {
		return ""
	}
	value := strings.TrimSpace(string(data))
	if _, err := strconv.Atoi(value); err != nil {
		return ""
	}
	return value
}

func extractPID(output string) string {
	fields := strings.Fields(output)
	for index, field := range fields {
		if strings.Trim(strings.ToLower(field), "():") != "pid" || index+1 >= len(fields) {
			continue
		}
		value := strings.Trim(fields[index+1], "(),:")
		if _, err := strconv.Atoi(value); err == nil {
			return value
		}
	}
	return ""
}

func sysvEnabled() bool {
	if commandExists("chkconfig") {
		output, err := exec.Command("chkconfig", "--list", serviceName).Output()
		if err == nil {
			for _, field := range strings.Fields(strings.ToLower(string(output))) {
				if strings.HasSuffix(field, ":on") {
					return true
				}
			}
		}
	}
	for _, runlevel := range []string{"2", "3", "4", "5"} {
		matches, _ := filepath.Glob("/etc/rc" + runlevel + ".d/S??" + serviceName)
		if len(matches) > 0 {
			return true
		}
	}
	return false
}

func createServiceUser(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	if runtime.GOOS == "windows" {
		return nil
	}
	home, err := serviceAccountHome(cfg)
	if err != nil {
		return err
	}
	created, createdGroup := false, false
	switch runtime.GOOS {
	case "darwin":
		if exec.Command("dscl", ".", "-read", "/Users/"+serviceAccountName).Run() == nil {
			return nil
		}
		id, err := freeMacSystemID()
		if err != nil {
			return err
		}
		groupID := id
		if exec.Command("dscl", ".", "-read", "/Groups/"+serviceAccountName).Run() == nil {
			groupData, groupErr := exec.Command("dscl", ".", "-read", "/Groups/"+serviceAccountName, "PrimaryGroupID").Output()
			if groupErr != nil {
				return fmt.Errorf("read macOS service group: %w", groupErr)
			}
			fields := strings.Fields(string(groupData))
			if len(fields) < 2 {
				return errors.New("macOS service group has no primary group ID")
			}
			groupID, createdGroup = fields[len(fields)-1], false
		} else {
			createdGroup = true
		}
		groupOps := [][]string{{".", "-create", "/Groups/" + serviceAccountName, "PrimaryGroupID", groupID}, {".", "-create", "/Groups/" + serviceAccountName, "RealName", serviceAccountName + " service"}}
		if createdGroup {
			groupOps = append([][]string{{".", "-create", "/Groups/" + serviceAccountName}}, groupOps...)
		}
		userOps := [][]string{{".", "-create", "/Users/" + serviceAccountName}, {".", "-create", "/Users/" + serviceAccountName, "UniqueID", id}, {".", "-create", "/Users/" + serviceAccountName, "PrimaryGroupID", groupID}, {".", "-create", "/Users/" + serviceAccountName, "UserShell", "/usr/bin/false"}, {".", "-create", "/Users/" + serviceAccountName, "NFSHomeDirectory", home}}
		for _, args := range append(groupOps, userOps...) {
			if err := exec.Command("dscl", args...).Run(); err != nil {
				return fmt.Errorf("create macOS service account/group: %w", err)
			}
		}
		created = true
	case "freebsd":
		if exec.Command("pw", "usershow", serviceAccountName).Run() == nil {
			return nil
		}
		id, err := findAvailableSystemID(200, 899)
		if err != nil {
			return err
		}
		if exec.Command("pw", "groupshow", serviceAccountName).Run() != nil {
			if err := exec.Command("pw", "groupadd", "-n", serviceAccountName, "-g", strconv.Itoa(id)).Run(); err != nil {
				return fmt.Errorf("create BSD service group: %w", err)
			}
			createdGroup = true
		}
		if err := exec.Command("pw", "useradd", "-n", serviceAccountName, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/usr/sbin/nologin", "-c", serviceAccountName+" service account").Run(); err != nil {
			return fmt.Errorf("create BSD service user: %w", err)
		}
		created = true
	case "openbsd", "netbsd":
		if exec.Command("id", "-u", serviceAccountName).Run() == nil {
			return nil
		}
		id, err := findAvailableSystemID(200, 899)
		if err != nil {
			return err
		}
		if !commandExists("groupadd") || !commandExists("useradd") {
			return fmt.Errorf("%w: groupadd and useradd are required to create the BSD service account", ErrUnavailable)
		}
		if err := exec.Command("groupadd", "-g", strconv.Itoa(id), serviceAccountName).Run(); err != nil {
			return fmt.Errorf("create BSD service group: %w", err)
		}
		createdGroup = true
		if err := exec.Command("useradd", "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/sbin/nologin", "-c", serviceAccountName+" service account", serviceAccountName).Run(); err != nil {
			return fmt.Errorf("create BSD service user: %w", err)
		}
		created = true
	default:
		if exec.Command("id", "-u", serviceAccountName).Run() == nil {
			return nil
		}
		id, err := findAvailableSystemID(200, 899)
		if err != nil {
			return err
		}
		if exec.Command("getent", "group", serviceAccountName).Run() != nil {
			if commandExists("groupadd") {
				if err := exec.Command("groupadd", "--system", "--gid", strconv.Itoa(id), serviceAccountName).Run(); err != nil {
					return fmt.Errorf("create service group: %w", err)
				}
			} else if commandExists("addgroup") {
				if err := exec.Command("addgroup", "-S", "-g", strconv.Itoa(id), serviceAccountName).Run(); err != nil {
					return fmt.Errorf("create service group: %w", err)
				}
			} else {
				return fmt.Errorf("%w: neither groupadd nor addgroup is available", ErrUnavailable)
			}
			createdGroup = true
		}
		if commandExists("useradd") {
			if err := exec.Command("useradd", "--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--home-dir", home, "--no-create-home", "--shell", "/sbin/nologin", "--comment", serviceAccountName+" service account", serviceAccountName).Run(); err != nil {
				return fmt.Errorf("create service user: %w", err)
			}
		} else if commandExists("adduser") {
			if err := exec.Command("adduser", "-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", serviceAccountName, "-h", home, "-s", "/sbin/nologin", "-g", serviceAccountName+" service account", serviceAccountName).Run(); err != nil {
				return fmt.Errorf("create service user: %w", err)
			}
		} else {
			return fmt.Errorf("%w: neither useradd nor adduser is available", ErrUnavailable)
		}
		created = true
	}
	if created {
		if err := os.MkdirAll("/var/lib/webappsgo", 0755); err != nil {
			return err
		}
		groupValue := "0"
		if createdGroup {
			groupValue = "1"
		}
		if err := os.WriteFile("/var/lib/webappsgo/.casanon-service-account-created", []byte("user=1\ngroup="+groupValue+"\n"), 0600); err != nil {
			return err
		}
	}
	return nil
}

func freeMacSystemID() (string, error) {
	users, err := exec.Command("dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return "", fmt.Errorf("list macOS user IDs: %w", err)
	}
	groups, err := exec.Command("dscl", ".", "-list", "/Groups", "PrimaryGroupID").Output()
	if err != nil {
		return "", fmt.Errorf("list macOS group IDs: %w", err)
	}
	used := map[string]bool{}
	for _, listing := range [][]byte{users, groups} {
		for _, line := range strings.Split(string(listing), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 1 {
				used[fields[len(fields)-1]] = true
			}
		}
	}
	for id := 399; id >= 200; id-- {
		value := strconv.Itoa(id)
		if !reservedServiceIDs[id] && !used[value] {
			return value, nil
		}
	}
	return "", errors.New("no free macOS system user/group ID is available in 200-399")
}

func findAvailableSystemID(minimum, maximum int) (int, error) {
	for id := maximum; id >= minimum; id-- {
		if reservedServiceIDs[id] {
			continue
		}
		value := strconv.Itoa(id)
		if _, err := user.LookupId(value); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(value); err == nil {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available service UID/GID in range %d-%d", minimum, maximum)
}

func deleteServiceUser() error {
	if !isElevated() || runtime.GOOS == "windows" {
		return nil
	}
	marker := "/var/lib/webappsgo/.casanon-service-account-created"
	if !exists(marker) {
		return nil
	}
	markerData, err := os.ReadFile(marker)
	if err != nil {
		return err
	}
	removeGroup := strings.Contains(string(markerData), "group=1")
	if err := stopServiceAccountProcesses(); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		if err := exec.Command("dscl", ".", "-delete", "/Users/"+serviceAccountName).Run(); err != nil {
			return fmt.Errorf("delete service user: %w", err)
		}
	case "freebsd":
		if err := exec.Command("pw", "userdel", serviceAccountName).Run(); err != nil {
			return fmt.Errorf("delete service user: %w", err)
		}
	case "openbsd", "netbsd":
		if err := exec.Command("userdel", serviceAccountName).Run(); err != nil {
			return fmt.Errorf("delete service user: %w", err)
		}
	default:
		deleteUser := "userdel"
		if !commandExists(deleteUser) && commandExists("deluser") {
			deleteUser = "deluser"
		}
		if !commandExists(deleteUser) {
			return fmt.Errorf("%w: neither userdel nor deluser is available", ErrUnavailable)
		}
		if err := exec.Command(deleteUser, serviceAccountName).Run(); err != nil {
			return fmt.Errorf("delete service user: %w", err)
		}
	}
	if removeGroup {
		_, lookupErr := user.LookupGroup(serviceAccountName)
		var unknownGroup user.UnknownGroupError
		if lookupErr != nil && !errors.As(lookupErr, &unknownGroup) {
			return fmt.Errorf("check service group before deletion: %w", lookupErr)
		}
		if lookupErr == nil {
			switch runtime.GOOS {
			case "darwin":
				if err := exec.Command("dscl", ".", "-delete", "/Groups/"+serviceAccountName).Run(); err != nil {
					return fmt.Errorf("delete service group: %w", err)
				}
			case "freebsd":
				if err := exec.Command("pw", "groupdel", serviceAccountName).Run(); err != nil {
					return fmt.Errorf("delete service group: %w", err)
				}
			case "openbsd", "netbsd":
				if err := exec.Command("groupdel", serviceAccountName).Run(); err != nil {
					return fmt.Errorf("delete service group: %w", err)
				}
			default:
				deleteGroup := "groupdel"
				if !commandExists(deleteGroup) && commandExists("delgroup") {
					deleteGroup = "delgroup"
				}
				if !commandExists(deleteGroup) {
					return fmt.Errorf("%w: neither groupdel nor delgroup is available", ErrUnavailable)
				}
				if err := exec.Command(deleteGroup, serviceAccountName).Run(); err != nil {
					return fmt.Errorf("delete service group: %w", err)
				}
			}
		}
	}
	if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func stopServiceAccountProcesses() error {
	if !commandExists("pkill") || !commandExists("pgrep") {
		return fmt.Errorf("%w: pkill and pgrep are required to remove the service account safely", ErrUnavailable)
	}
	if err := exec.Command("pkill", "-TERM", "-u", serviceAccountName).Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return fmt.Errorf("stop service account processes: %w", err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := exec.Command("pgrep", "-u", serviceAccountName).Run(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
				return nil
			}
			return fmt.Errorf("check service account processes: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := exec.Command("pkill", "-KILL", "-u", serviceAccountName).Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return fmt.Errorf("force stop service account processes: %w", err)
		}
	}
	if err := exec.Command("pgrep", "-u", serviceAccountName).Run(); err == nil {
		return errors.New("service account processes remained after termination")
	} else {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return fmt.Errorf("check service account processes after termination: %w", err)
		}
	}
	return nil
}

func (m manager) installWindows() error {
	if m.user {
		return nil
	}
	serviceAccount := "NT SERVICE\\" + serviceName
	_, projectName, _ := serviceIdentityNames(m.cfg)
	queryErr := exec.Command("sc.exe", "query", serviceName).Run()
	if queryErr == nil {
		if err := m.run("sc.exe", "config", serviceName, "binPath=", windowsCommand(m.bin, serviceFlags(m.cfg)), "start=", "auto", "obj=", serviceAccount); err != nil {
			return err
		}
	} else if err := m.run("sc.exe", "create", serviceName, "binPath=", windowsCommand(m.bin, serviceFlags(m.cfg)), "start=", "auto", "obj=", serviceAccount); err != nil {
		return err
	}
	if err := setWindowsServiceDatabaseDirectory(m.cfg.DatabaseDir); err != nil {
		return fmt.Errorf("configure Windows service database directory: %w", err)
	}
	for _, path := range serviceManagedPaths(m.cfg) {
		if path == "" {
			continue
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return fmt.Errorf("create Windows service directory %s: %w", path, err)
		}
		if err := m.run("icacls.exe", path, "/inheritance:r", "/grant:r", serviceAccount+":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F", "/T"); err != nil {
			return err
		}
	}
	if err := m.run("icacls.exe", filepath.Dir(m.bin), "/inheritance:r", "/grant:r", serviceAccount+":(OI)(CI)RX", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F", "/T"); err != nil {
		return err
	}
	return m.run("sc.exe", "description", serviceName, projectName+" anonymity gateway")
}
