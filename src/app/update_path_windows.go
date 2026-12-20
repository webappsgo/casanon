//go:build windows

package app

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/service"
	updatepkg "github.com/webappsgo/casanon/src/update"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type windowsUpdateRequest struct {
	ProjectName  string   `json:"project_name"`
	ProjectOrg   string   `json:"project_org"`
	InternalName string   `json:"internal_name"`
	Version      string   `json:"version"`
	BuildEpoch   string   `json:"build_epoch"`
	DataDir      string   `json:"data_dir"`
	CurrentPath  string   `json:"current_path"`
	Arguments    []string `json:"arguments"`
	ParentPID    uint32   `json:"parent_pid"`
}

func userInstallPathAllowed() bool {
	path := executablePath()
	if path == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	security, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil || !owner.Equals(current.User.Sid) {
		return false
	}
	directory := filepath.Dir(path)
	probe, err := os.CreateTemp(directory, ".casanon-update-check-")
	if err != nil {
		return false
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil || removeErr != nil {
		return false
	}
	return true
}

func expectedUpdateOwner(cfg config.ServerConfig) (string, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.InternalName))
	if name == "" {
		return "", os.ErrInvalid
	}
	sid, err := windows.StringToSid("NT SERVICE\\" + name)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

func currentUpdateOwner() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return ""
	}
	return user.User.Sid.String()
}

func setWindowsFileOwner(path, identity string) error {
	sid, err := windows.StringToSid(identity)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil)
}

func reexecUpdatedBinary(path, version string, cfg config.ServerConfig) error {
	_ = path
	_ = version
	_ = cfg
	return errors.New("Windows update restart requires the elevated service updater")
}

func windowsServiceProcess() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}

func startWindowsUpdater(cfg config.ServerConfig, arguments []string) error {
	currentPath := executablePath()
	if currentPath == "" {
		return errors.New("installed executable path is unavailable")
	}
	updater, err := os.CreateTemp(filepath.Dir(currentPath), ".casanon-updater-*.exe")
	if err != nil {
		return fmt.Errorf("create protected Windows updater copy: %w", err)
	}
	updaterPath := updater.Name()
	removeUpdater := true
	defer func() {
		if removeUpdater {
			_ = updater.Close()
		}
	}()
	source, err := os.Open(currentPath)
	if err != nil {
		_ = updater.Close()
		_ = os.Remove(updaterPath)
		return fmt.Errorf("open installed updater source: %w", err)
	}
	if _, err := io.Copy(updater, source); err != nil {
		_ = source.Close()
		_ = updater.Close()
		_ = os.Remove(updaterPath)
		return fmt.Errorf("copy Windows updater: %w", err)
	}
	if err := source.Close(); err != nil {
		_ = updater.Close()
		_ = os.Remove(updaterPath)
		return fmt.Errorf("close installed updater source: %w", err)
	}
	if err := updater.Close(); err != nil {
		_ = os.Remove(updaterPath)
		return fmt.Errorf("close copied Windows updater: %w", err)
	}
	request := windowsUpdateRequest{
		ProjectName: cfg.ProjectName, ProjectOrg: cfg.ProjectOrg, InternalName: cfg.InternalName,
		Version: cfg.Version, BuildEpoch: cfg.BuildEpoch, DataDir: cfg.DataDir,
		CurrentPath: currentPath, Arguments: stripUpdateArguments(arguments), ParentPID: uint32(os.Getpid()),
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		_ = os.Remove(updaterPath)
		return err
	}
	command := exec.Command(updaterPath, "--internal-update-helper", base64.RawURLEncoding.EncodeToString(encoded))
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		_ = os.Remove(updaterPath)
		return fmt.Errorf("start copied Windows updater: %w", err)
	}
	if err := command.Process.Release(); err != nil {
		return fmt.Errorf("release Windows updater process: %w", err)
	}
	removeUpdater = false
	return nil
}

func stripUpdateArguments(arguments []string) []string {
	result := make([]string, 0, len(arguments))
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if argument == "--update" {
			if index+1 < len(arguments) {
				index++
			}
			continue
		}
		if strings.HasPrefix(argument, "--update=") {
			continue
		}
		result = append(result, argument)
	}
	return result
}

func RunUpdateHelper(encoded string) (exitCode int) {
	helperPath, err := os.Executable()
	if err != nil || !strings.HasPrefix(filepath.Base(helperPath), ".casanon-updater-") || !strings.HasSuffix(strings.ToLower(filepath.Base(helperPath)), ".exe") {
		return 2
	}
	helperPath, err = filepath.Abs(helperPath)
	if err != nil {
		return 2
	}
	helperPath = filepath.Clean(helperPath)
	defer func() {
		if cleanupErr := scheduleWindowsUpdaterCleanup(helperPath, os.Getpid()); cleanupErr != nil {
			fmt.Fprintf(os.Stderr, "cannot schedule exact-path Windows updater cleanup: %v\n", cleanupErr)
			if exitCode == 0 {
				exitCode = 1
			}
		}
	}()
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return 2
	}
	var request windowsUpdateRequest
	if err := json.Unmarshal(data, &request); err != nil || request.ProjectName == "" || request.ProjectOrg == "" || request.Version == "" || request.DataDir == "" || request.CurrentPath == "" || request.ParentPID == 0 {
		return 2
	}
	request.CurrentPath = filepath.Clean(request.CurrentPath)
	if !filepath.IsAbs(request.CurrentPath) || filepath.Base(request.CurrentPath) != request.ProjectName+".exe" || filepath.Dir(request.CurrentPath) != filepath.Dir(helperPath) {
		return 2
	}
	if !processStartedElevated() && !userInstallPathAllowed() {
		return 77
	}
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE, false, request.ParentPID)
	if err != nil {
		if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return 1
		}
	} else {
		defer windows.CloseHandle(parent)
		result, waitErr := windows.WaitForSingleObject(parent, 30000)
		if waitErr != nil || result != windows.WAIT_OBJECT_0 {
			return 1
		}
	}
	cfg := config.ServerConfig{
		ProjectName: request.ProjectName, ProjectOrg: request.ProjectOrg,
		InternalName: request.InternalName, Version: request.Version,
		BuildEpoch: request.BuildEpoch, DataDir: request.DataDir,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := applyWindowsUpdate(ctx, cfg, request.CurrentPath, request.Arguments); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func scheduleWindowsUpdaterCleanup(path string, processID int) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absolute = filepath.Clean(absolute)
	quotedPath := strings.ReplaceAll(absolute, "'", "''")
	script := fmt.Sprintf("$p=Get-Process -Id %d -ErrorAction SilentlyContinue;if($p){$p.WaitForExit()};[System.IO.File]::Delete('%s')", processID, quotedPath)
	units := utf16.Encode([]rune(script))
	encoded := make([]byte, len(units)*2)
	for index, unit := range units {
		binary.LittleEndian.PutUint16(encoded[index*2:], unit)
	}
	encodedScript := base64.StdEncoding.EncodeToString(encoded)
	systemDirectory, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(systemDirectory) {
		return errors.New("trusted Windows system directory is unavailable")
	}
	powershell := filepath.Join(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe")
	command := exec.Command(powershell, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encodedScript)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Windows updater cleanup process: %w", err)
	}
	if err := command.Process.Release(); err != nil {
		return fmt.Errorf("release Windows updater cleanup process: %w", err)
	}
	return nil
}

func applyWindowsUpdate(ctx context.Context, cfg config.ServerConfig, currentPath string, arguments []string) (returnErr error) {
	updateDir := filepath.Join(cfg.DataDir, "update")
	var candidate *os.Process
	swapped, serviceStopped, finished := false, false, false
	serviceInstalled := false
	defer func() {
		if finished {
			return
		}
		if candidate != nil {
			_ = candidate.Kill()
		}
		if serviceInstalled && (serviceStopped || swapped) {
			_ = service.StopWindowsService(context.Background(), cfg)
		}
		if swapped {
			if _, rollbackErr := updatepkg.RollbackUpdate(updateDir, currentPath); rollbackErr != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("rollback incomplete Windows update: %w", rollbackErr))
			}
		}
		if serviceInstalled && serviceStopped {
			if startErr := service.StartWindowsService(context.Background(), cfg); startErr != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("restart Windows service after update failure: %w", startErr))
			}
		}
	}()
	staged := filepath.Join(updateDir, cfg.ProjectName+".new")
	versionPath := filepath.Join(updateDir, cfg.ProjectName+".version")
	defer os.Remove(staged)
	defer os.Remove(versionPath)
	version, err := updatepkg.ReadStagedVersion(versionPath)
	if err != nil {
		return err
	}
	client := updatepkg.Client{HTTP: &http.Client{Timeout: 20 * time.Second}, Owner: cfg.ProjectOrg, Repository: cfg.ProjectName, UserAgent: cfg.ProjectName + "/" + cfg.Version}
	release, err := client.FindRelease(ctx, version)
	if err != nil {
		return err
	}
	runningRelease, err := client.FindRunningRelease(ctx, cfg.Version)
	if err != nil {
		return err
	}
	newer, err := updatepkg.IsReleaseNewerCompared(release, cfg.Version, runningRelease, cfg.BuildEpoch)
	if err != nil || !newer {
		if err != nil {
			return err
		}
		return errors.New("staged Windows release is not newer than the installed version")
	}
	assetName := cfg.ProjectName + "-windows-" + runtime.GOARCH + ".exe"
	digest, err := client.ReleaseDigest(ctx, release, assetName)
	if err != nil {
		return err
	}
	serviceInstalled, err = service.WindowsServiceInstalled(cfg)
	if err != nil {
		return err
	}
	if _, pendingErr := updatepkg.ReadPendingRecord(currentPath); pendingErr == nil {
		if serviceInstalled {
			if err := service.StopWindowsService(ctx, cfg); err != nil {
				return err
			}
			serviceStopped = true
		}
		if _, err := updatepkg.PrepareStartup(updateDir, currentPath, cfg.Version, ""); err != nil {
			finished = true
			return fmt.Errorf("recover previous Windows update: %w", err)
		}
		if serviceInstalled {
			if err := service.StartWindowsService(ctx, cfg); err != nil {
				return err
			}
			serviceStopped = false
		}
		return errors.New("previous Windows update was recovered; retry the update command")
	} else if !errors.Is(pendingErr, os.ErrNotExist) {
		return fmt.Errorf("inspect pending Windows update: %w", pendingErr)
	}
	owner := currentUpdateOwner()
	if serviceInstalled {
		owner, err = expectedUpdateOwner(cfg)
		if err != nil {
			return err
		}
	}
	protected, err := updatepkg.ProtectStagedBinary(staged, currentPath, digest, owner)
	if err != nil {
		return err
	}
	if err := updatepkg.ClearReadyMarker(updateDir, version); err != nil {
		_ = os.Remove(protected)
		return fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	if serviceInstalled {
		if err := service.StopWindowsService(ctx, cfg); err != nil {
			_ = os.Remove(protected)
			return err
		}
		serviceStopped = true
	}
	record := updatepkg.PendingRecord{PreviousVersion: cfg.Version, AttemptedVersion: version, Attempt: version, InstallPath: currentPath}
	if err := updatepkg.ReplaceBinary(currentPath, protected, record); err != nil {
		return err
	}
	swapped = true
	if err := updatepkg.WriteAttemptMarker(updateDir, version); err != nil {
		return err
	}
	if err := setWindowsFileOwner(filepath.Join(updateDir, version+".attempt"), owner); err != nil {
		return fmt.Errorf("set update attempt marker owner: %w", err)
	}
	if serviceInstalled {
		if err := service.StartWindowsService(ctx, cfg); err != nil {
			return err
		}
	} else {
		command := exec.Command(currentPath, arguments...)
		command.Env = os.Environ()
		if err := command.Start(); err != nil {
			_, _ = updatepkg.RollbackUpdate(updateDir, currentPath)
			return fmt.Errorf("start updated per-user server: %w", err)
		}
		candidate = command.Process
		defer candidate.Release()
	}
	ownerForReady := owner
	if serviceInstalled {
		ownerForReady, err = expectedUpdateOwner(cfg)
		if err != nil {
			return err
		}
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(90 * time.Second)
	defer deadline.Stop()
	for {
		ready, readyErr := updatepkg.HasReadyMarker(updateDir, version, ownerForReady)
		if readyErr != nil {
			return readyErr
		}
		if ready {
			if err := updatepkg.FinalizeUpdate(updateDir, currentPath); err != nil {
				return err
			}
			finished = true
			if candidate != nil {
				_ = candidate.Release()
				candidate = nil
			}
			_ = os.Remove(staged)
			_ = os.Remove(versionPath)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("updated Windows server did not become ready within 90 seconds")
		case <-ticker.C:
		}
	}
}
