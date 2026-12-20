package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

func resolveAppPath(path string) (string, bool, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", false, err
	}
	return resolveAppPathParts(filepath.Clean(absolute), make(map[string]struct{}))
}

func resolveAppPathParts(path string, seen map[string]struct{}) (string, bool, error) {
	path = filepath.Clean(path)
	if path == filepath.Dir(path) {
		return path, false, nil
	}
	parent, parentLinked, err := resolveAppPathParts(filepath.Dir(path), seen)
	if err != nil {
		return "", false, err
	}
	candidate := filepath.Join(parent, filepath.Base(path))
	info, err := os.Lstat(candidate)
	if errors.Is(err, os.ErrNotExist) {
		return candidate, parentLinked, nil
	}
	if err != nil {
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if _, exists := seen[candidate]; exists {
			return "", false, fmt.Errorf("symlink loop at %s", candidate)
		}
		seen[candidate] = struct{}{}
		defer delete(seen, candidate)
		target, readErr := os.Readlink(candidate)
		if readErr != nil {
			return "", false, readErr
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(parent, target)
		}
		resolved, _, resolveErr := resolveAppPathParts(filepath.Clean(target), seen)
		return resolved, true, resolveErr
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false, err
	}
	return filepath.Clean(resolved), parentLinked, nil
}

var (
	ErrPathTraversal = errors.New("path traversal attempt detected")
	ErrInvalidPath   = errors.New("invalid path characters")
	ErrPathTooLong   = errors.New("path exceeds maximum length")

	validPathSegment = regexp.MustCompile(`^[a-z0-9_-]+$`)
	validFileSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

func SafePath(input string) (string, error) {
	if err := validatePath(input); err != nil {
		return "", err
	}
	return normalizePath(input), nil
}

func SafeResourcePath(input string) (string, error) {
	if len(input) > 2048 || strings.Contains(input, "\\") {
		return "", ErrPathTraversal
	}
	var kept []string
	for _, segment := range strings.Split(strings.Trim(input, "/"), "/") {
		if segment == "" {
			continue
		}
		if len(segment) > 255 || !validFileSegment.MatchString(segment) {
			return "", ErrInvalidPath
		}
		kept = append(kept, segment)
	}
	if len(kept) == 0 {
		return "", ErrInvalidPath
	}
	return strings.Join(kept, "/"), nil
}

func SafeDirPath(input string) (string, error) {
	if input == "" {
		return "", ErrInvalidPath
	}
	for _, character := range input {
		if unicode.IsControl(character) {
			return "", ErrInvalidPath
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(input), "/") {
		if segment == ".." {
			return "", ErrPathTraversal
		}
	}
	return filepath.Clean(input), nil
}

func SafeFilePath(baseDir, userPath string) (string, error) {
	safe, err := SafeResourcePath(userPath)
	if err != nil {
		return "", err
	}
	fullPath := filepath.Join(baseDir, safe)
	absPath, err := filepath.Abs(fullPath)
	if err != nil {
		return "", err
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(absPath, absBase+string(filepath.Separator)) && absPath != absBase {
		return "", ErrPathTraversal
	}
	return absPath, nil
}

func normalizePath(input string) string {
	if input == "" {
		return ""
	}
	cleaned := strings.Trim(path.Clean(input), "/")
	if strings.Contains(cleaned, "..") {
		return ""
	}
	return cleaned
}

func validatePathSegment(segment string) error {
	if segment == "" {
		return ErrInvalidPath
	}
	if len(segment) > 64 {
		return ErrPathTooLong
	}
	if !validPathSegment.MatchString(segment) {
		return ErrInvalidPath
	}
	if segment == "." || segment == ".." {
		return ErrPathTraversal
	}
	return nil
}

func validatePath(value string) error {
	if len(value) > 2048 {
		return ErrPathTooLong
	}
	if strings.Contains(value, "..") {
		return ErrPathTraversal
	}
	for _, segment := range strings.Split(strings.Trim(value, "/"), "/") {
		if segment == "" {
			continue
		}
		if err := validatePathSegment(segment); err != nil {
			return err
		}
	}
	return nil
}
