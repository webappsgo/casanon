package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

type Result struct {
	Current   string
	Latest    string
	Channel   string
	Release   *Release
	Available bool
}

type Client struct {
	HTTP       *http.Client
	Owner      string
	Repository string
	UserAgent  string
	Now        func() time.Time
}

const maxReleaseAssetBytes = 256 << 20

var stableTag = regexp.MustCompile(`^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var timestampBetaTag = regexp.MustCompile(`^([0-9]{14})-beta$`)
var semverBetaTag = regexp.MustCompile(`^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)
var betaTag = regexp.MustCompile(`^(?:[0-9]{14}|[vV]?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))-beta$`)

func NormalizeChannel(channel string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(channel)) {
	case "", "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("unsupported update channel %q", channel)
	}
}

func (c Client) Check(ctx context.Context, current, channel, buildEpoch string, deferDays int, scheduled bool) (Result, error) {
	canonical, err := NormalizeChannel(channel)
	if err != nil {
		return Result{}, err
	}
	if c.Owner == "" || c.Repository == "" || c.UserAgent == "" {
		return Result{}, errors.New("update repository and user agent are required")
	}
	if deferDays < 0 || deferDays > 365 {
		return Result{}, errors.New("update defer days must be between 0 and 365")
	}
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	releases, err := c.fetchReleases(ctx, base)
	if err != nil {
		if errors.Is(err, errNoReleases) {
			return Result{Current: current, Latest: current, Channel: canonical}, nil
		}
		return Result{}, err
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	selected, err := selectRelease(releases, current, canonical, buildEpoch, deferDays, scheduled, c.Now().UTC())
	if err != nil {
		return Result{}, err
	}
	result := Result{Current: current, Latest: current, Channel: canonical}
	if selected != nil {
		result.Release = selected
		result.Latest = selected.TagName
		result.Available = true
	}
	return result, nil
}

// FindRelease returns one release with the exact published tag. It fails closed
// when the tag is absent or ambiguous so startup recovery never verifies bytes
// against a different release selected by channel ordering.
func (c Client) FindRelease(ctx context.Context, version string) (Release, error) {
	if c.Owner == "" || c.Repository == "" || c.UserAgent == "" || version == "" {
		return Release{}, errors.New("update repository, user agent, and version are required")
	}
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	releases, err := c.fetchReleases(ctx, base)
	if err != nil {
		return Release{}, err
	}
	var found *Release
	for index := range releases {
		if releases[index].TagName != version {
			continue
		}
		if found != nil {
			return Release{}, fmt.Errorf("release tag %q is ambiguous", version)
		}
		found = &releases[index]
	}
	if found == nil {
		return Release{}, fmt.Errorf("release tag %q was not found", version)
	}
	return *found, nil
}

// FindRunningRelease returns the release metadata for a running release tag.
// A nil result means the running build has no exact release metadata and the
// caller must compare against its embedded build epoch.
func (c Client) FindRunningRelease(ctx context.Context, version string) (*Release, error) {
	if c.Owner == "" || c.Repository == "" || c.UserAgent == "" || version == "" {
		return nil, errors.New("update repository, user agent, and version are required")
	}
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	releases, err := c.fetchReleases(ctx, base)
	if err != nil {
		if errors.Is(err, errNoReleases) {
			return nil, nil
		}
		return nil, err
	}
	var found *Release
	for index := range releases {
		if !sameReleaseVersion(releases[index].TagName, version) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("running release version %q is ambiguous", version)
		}
		found = &releases[index]
	}
	if found == nil {
		return nil, nil
	}
	return found, nil
}

// ReleaseDigest fetches the published SHA-256 manifest over HTTPS and returns
// the digest for the exact platform asset. The caller must still hash and
// compare the protected staged copy.
func (c Client) ReleaseDigest(ctx context.Context, release Release, assetName string) (string, error) {
	if assetName == "" || filepath.Base(assetName) != assetName {
		return "", errors.New("update asset name is invalid")
	}
	var checksumURL string
	checksumAssets := 0
	binaryAssets := 0
	for _, asset := range release.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
			checksumAssets++
		}
		if asset.Name == assetName {
			binaryAssets++
		}
	}
	if checksumAssets != 1 || checksumURL == "" || binaryAssets != 1 {
		return "", errors.New("release must contain exactly one checksum manifest and one platform binary")
	}
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	manifest, err := c.fetchAsset(ctx, base, checksumURL, 1<<20)
	if err != nil {
		return "", fmt.Errorf("fetch release checksum: %w", err)
	}
	return checksumForAsset(string(manifest), assetName)
}

var errNoReleases = errors.New("release repository has no releases")

func (c Client) fetchReleases(ctx context.Context, client *http.Client) ([]Release, error) {
	endpoint := "https://api.github.com/repos/" + url.PathEscape(c.Owner) + "/" + url.PathEscape(c.Repository) + "/releases"
	const pageSize, maxPages = 100, 20
	releases := make([]Release, 0, pageSize)
	for page := 1; page <= maxPages; page++ {
		requestURL, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("parse release endpoint: %w", err)
		}
		query := requestURL.Query()
		query.Set("per_page", strconv.Itoa(pageSize))
		query.Set("page", strconv.Itoa(page))
		requestURL.RawQuery = query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("create release request: %w", err)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", c.UserAgent)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch releases page %d: %w", page, err)
		}
		if resp.StatusCode == http.StatusNotFound && page == 1 {
			_ = resp.Body.Close()
			return nil, errNoReleases
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("release service returned HTTP %d", resp.StatusCode)
		}
		var currentPage []Release
		decoder := json.NewDecoder(io.LimitReader(resp.Body, 8<<20))
		decodeErr := decoder.Decode(&currentPage)
		closeErr := resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("decode releases page %d: %w", page, decodeErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close releases page %d: %w", page, closeErr)
		}
		releases = append(releases, currentPage...)
		if len(currentPage) < pageSize {
			return releases, nil
		}
	}
	return nil, errors.New("release history exceeds the update check page limit")
}

func selectRelease(releases []Release, current, channel, buildEpoch string, deferDays int, scheduled bool, now time.Time) (*Release, error) {
	var running *Release
	eligible := make([]Release, 0, len(releases))
	cutoff := now.Add(-time.Duration(deferDays) * 24 * time.Hour)
	for i := range releases {
		r := releases[i]
		if sameReleaseVersion(r.TagName, current) {
			running = &releases[i]
		}
		if r.PublishedAt.IsZero() || r.PublishedAt.After(now) || !channelIncludes(channel, r.TagName) {
			continue
		}
		if scheduled && channel != "devel" && r.PublishedAt.After(cutoff) {
			continue
		}
		eligible = append(eligible, r)
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		return releaseLess(eligible[i], eligible[j])
	})
	var stable, beta, devel *Release
	for i := range eligible {
		candidate := &eligible[i]
		switch {
		case candidate.TagName == "devel":
			if devel == nil || candidate.PublishedAt.After(devel.PublishedAt) {
				devel = candidate
			}
		case stableTag.MatchString(candidate.TagName):
			if stable == nil || releaseLess(*stable, *candidate) {
				stable = candidate
			}
		case betaTag.MatchString(candidate.TagName):
			if beta == nil || releaseLess(*beta, *candidate) {
				beta = candidate
			}
		}
	}
	var choices []*Release
	if stable != nil {
		choices = append(choices, stable)
	}
	if beta != nil {
		choices = append(choices, beta)
	}
	if devel != nil {
		choices = append(choices, devel)
	}
	sort.SliceStable(choices, func(i, j int) bool {
		if choices[i].PublishedAt.Equal(choices[j].PublishedAt) {
			return stableTag.MatchString(choices[i].TagName) && !stableTag.MatchString(choices[j].TagName)
		}
		return choices[i].PublishedAt.Before(choices[j].PublishedAt)
	})
	for i := len(choices) - 1; i >= 0; i-- {
		newer, err := releaseNewer(*choices[i], current, running, buildEpoch)
		if err != nil {
			return nil, err
		}
		if newer {
			return choices[i], nil
		}
	}
	return nil, nil
}

func channelIncludes(channel, tag string) bool {
	switch channel {
	case "stable":
		return stableTag.MatchString(tag)
	case "beta":
		return stableTag.MatchString(tag) || betaTag.MatchString(tag)
	case "devel":
		return tag == "devel" || stableTag.MatchString(tag) || betaTag.MatchString(tag)
	default:
		return false
	}
}

func releaseLess(a, b Release) bool {
	if a.TagName == "devel" || b.TagName == "devel" {
		if !a.PublishedAt.Equal(b.PublishedAt) {
			return a.PublishedAt.Before(b.PublishedAt)
		}
		return a.TagName != "devel" && b.TagName == "devel"
	}
	av, aStable := stableTag.FindStringSubmatch(a.TagName), stableTag.MatchString(a.TagName)
	bv, bStable := stableTag.FindStringSubmatch(b.TagName), stableTag.MatchString(b.TagName)
	if aStable && bStable {
		return semverPartsLess(av, bv)
	}
	aTimestampBeta := timestampBetaTag.FindStringSubmatch(a.TagName)
	bTimestampBeta := timestampBetaTag.FindStringSubmatch(b.TagName)
	aSemverBeta := semverBetaTag.FindStringSubmatch(a.TagName)
	bSemverBeta := semverBetaTag.FindStringSubmatch(b.TagName)
	if len(aTimestampBeta) > 0 && len(bTimestampBeta) > 0 {
		return aTimestampBeta[1] < bTimestampBeta[1]
	}
	if len(aSemverBeta) > 0 && len(bSemverBeta) > 0 {
		return semverPartsLess(aSemverBeta, bSemverBeta)
	}
	return a.PublishedAt.Before(b.PublishedAt)
}

func semverPartsLess(a, b []string) bool {
	for index := 1; index <= 3; index++ {
		if a[index] != b[index] {
			return decimalLess(a[index], b[index])
		}
	}
	return false
}

func decimalLess(a, b string) bool {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if a == "" {
		a = "0"
	}
	if b == "" {
		b = "0"
	}
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

func releaseNewer(candidate Release, current string, running *Release, buildEpoch string) (bool, error) {
	if sameReleaseVersion(candidate.TagName, current) {
		return false, nil
	}
	if stableTag.MatchString(candidate.TagName) && stableTag.MatchString(current) {
		return semverTagGreater(candidate.TagName, current), nil
	}
	if betaTag.MatchString(candidate.TagName) && betaTag.MatchString(current) {
		if sameBetaFormat(candidate.TagName, current) {
			return releaseLess(Release{TagName: current}, Release{TagName: candidate.TagName}), nil
		}
	}
	if candidate.TagName == "devel" {
		base, err := runningTime(running, buildEpoch)
		if err != nil {
			return false, err
		}
		return candidate.PublishedAt.After(base.Add(time.Hour)), nil
	}
	base, err := runningTime(running, buildEpoch)
	if err != nil {
		return false, err
	}
	if base.IsZero() {
		return false, nil
	}
	return candidate.PublishedAt.After(base), nil
}

func sameReleaseVersion(tag, current string) bool {
	if tag == current {
		return true
	}
	if stableTag.MatchString(tag) && stableTag.MatchString(current) {
		return normalizedStableTag(tag) == normalizedStableTag(current)
	}
	if semverBetaTag.MatchString(tag) && semverBetaTag.MatchString(current) {
		return normalizedBetaSemver(tag) == normalizedBetaSemver(current)
	}
	return false
}

func sameBetaFormat(a, b string) bool {
	return (timestampBetaTag.MatchString(a) && timestampBetaTag.MatchString(b)) ||
		(semverBetaTag.MatchString(a) && semverBetaTag.MatchString(b))
}

// IsReleaseNewer reports whether the exact official release is newer than the
// currently running build under the repository's channel version rules.
func IsReleaseNewer(candidate Release, current, buildEpoch string) (bool, error) {
	return releaseNewer(candidate, current, nil, buildEpoch)
}

// IsReleaseNewerCompared uses official metadata for the running release when
// available and the embedded build epoch only when that metadata is absent.
func IsReleaseNewerCompared(candidate Release, current string, running *Release, buildEpoch string) (bool, error) {
	return releaseNewer(candidate, current, running, buildEpoch)
}

func normalizedStableTag(version string) string {
	parts := stableTag.FindStringSubmatch(version)
	if len(parts) == 4 {
		return "v" + parts[1] + "." + parts[2] + "." + parts[3]
	}
	return ""
}

func normalizedBetaSemver(version string) string {
	parts := semverBetaTag.FindStringSubmatch(version)
	if len(parts) == 4 {
		return "v" + parts[1] + "." + parts[2] + "." + parts[3] + "-beta"
	}
	return ""
}

func runningTime(running *Release, buildEpoch string) (time.Time, error) {
	if running != nil && !running.PublishedAt.IsZero() {
		return running.PublishedAt, nil
	}
	if buildEpoch == "" {
		return time.Time{}, nil
	}
	seconds, err := parseBuildEpoch(buildEpoch)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid embedded build epoch: %w", err)
	}
	return time.Unix(seconds, 0).UTC(), nil
}

func parseBuildEpoch(value string) (int64, error) {
	return strconv.ParseInt(value, 10, 64)
}

func semverTagGreater(a, b string) bool { return releaseLess(Release{TagName: b}, Release{TagName: a}) }

// DownloadVerified writes an update binary only after its release-published
// SHA-256 manifest and the downloaded bytes agree. The caller owns the
// destination directory and must treat it as staging space.
func (c Client) DownloadVerified(ctx context.Context, release Release, projectName, destination string) (string, error) {
	if projectName == "" || destination == "" {
		return "", errors.New("project name and update destination are required")
	}
	assetName := projectName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	var binaryURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			binaryURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" {
		return "", errors.New("release is missing the platform binary or sha256.txt")
	}
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	digest, err := c.ReleaseDigest(ctx, release, assetName)
	if err != nil {
		return "", err
	}
	binary, err := c.fetchAsset(ctx, base, binaryURL, maxReleaseAssetBytes)
	if err != nil {
		return "", fmt.Errorf("download release binary: %w", err)
	}
	actual := sha256.Sum256(binary)
	if !strings.EqualFold(hex.EncodeToString(actual[:]), digest) {
		return "", errors.New("release binary checksum did not match sha256.txt")
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return "", fmt.Errorf("create update staging directory: %w", err)
	}
	path := filepath.Join(destination, projectName+".new")
	tmp, err := os.CreateTemp(destination, ".update-*")
	if err != nil {
		return "", fmt.Errorf("create staged binary: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("secure staged binary: %w", err)
	}
	if _, err := tmp.Write(binary); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write staged binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("sync staged binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staged binary: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return "", fmt.Errorf("publish staged binary: %w", err)
	}
	if !updateVersionPattern.MatchString(release.TagName) || strings.Contains(release.TagName, "..") {
		_ = os.Remove(path)
		return "", errors.New("release tag is invalid for update staging")
	}
	versionPath := filepath.Join(destination, projectName+".version")
	versionTemp, err := os.CreateTemp(destination, ".version-*")
	if err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("create staged version record: %w", err)
	}
	versionTempPath := versionTemp.Name()
	defer func() { _ = os.Remove(versionTempPath) }()
	if err := versionTemp.Chmod(0o600); err != nil {
		_ = versionTemp.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("secure staged version record: %w", err)
	}
	if _, err := io.WriteString(versionTemp, release.TagName+"\n"); err != nil {
		_ = versionTemp.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write staged version record: %w", err)
	}
	if err := versionTemp.Sync(); err != nil {
		_ = versionTemp.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("sync staged version record: %w", err)
	}
	if err := versionTemp.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close staged version record: %w", err)
	}
	if err := os.Rename(versionTempPath, versionPath); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("publish staged version record: %w", err)
	}
	return path, nil
}

func (c Client) fetchAsset(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, errors.New("release asset URL must use HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	clientCopy := *client
	previousRedirect := client.CheckRedirect
	clientCopy.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" {
			return errors.New("release asset redirect must use HTTPS")
		}
		if previousRedirect != nil {
			return previousRedirect(request, via)
		}
		if len(via) >= 10 {
			return errors.New("too many release asset redirects")
		}
		return nil
	}
	resp, err := clientCopy.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asset server returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("release asset exceeds size limit")
	}
	return data, nil
}

func checksumForAsset(contents, name string) (string, error) {
	var digest string
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		file := strings.TrimPrefix(fields[1], "*")
		if file != name {
			continue
		}
		if len(fields[0]) != sha256.Size*2 {
			break
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			break
		}
		if digest != "" {
			return "", fmt.Errorf("sha256.txt has duplicate checksums for %s", name)
		}
		digest = strings.ToLower(fields[0])
	}
	if digest == "" {
		return "", fmt.Errorf("sha256.txt has no valid checksum for %s", name)
	}
	return digest, nil
}
