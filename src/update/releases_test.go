package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type releaseRoundTripper func(*http.Request) (*http.Response, error)

func (f releaseRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func releaseResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestNormalizeChannelSupportsAliasesAndRejectsUnknownValues(t *testing.T) {
	for input, want := range map[string]string{"": "stable", " STABLE ": "stable", "beta": "beta", "rolling": "devel", "development": "devel"} {
		got, err := NormalizeChannel(input)
		if err != nil || got != want {
			t.Errorf("NormalizeChannel(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := NormalizeChannel("preview"); err == nil {
		t.Fatal("NormalizeChannel accepted an unsupported channel")
	}
}

func TestFindRunningReleaseMatchesStablePrefixVariant(t *testing.T) {
	client := Client{Owner: "example", Repository: "app", UserAgent: "app/test"}
	client.HTTP = &http.Client{Transport: releaseRoundTripper(func(*http.Request) (*http.Response, error) {
		return releaseResponse(http.StatusOK, `[{"tag_name":"v1.2.3","published_at":"2026-12-15T12:00:00Z"}]`), nil
	})}
	release, err := client.FindRunningRelease(context.Background(), "1.2.3")
	if err != nil || release == nil || release.TagName != "v1.2.3" {
		t.Fatalf("FindRunningRelease = %#v, %v; want matching v1.2.3 release", release, err)
	}
}

func TestReleaseTagsSupportStableAndBetaFormats(t *testing.T) {
	for _, tag := range []string{"1.2.3", "v1.2.3", "V1.2.3"} {
		if !stableTag.MatchString(tag) {
			t.Errorf("stableTag does not accept %q", tag)
		}
		if !sameReleaseVersion("v1.2.3", tag) {
			t.Errorf("stable tag %q is not recognized as the same release", tag)
		}
	}
	for _, tag := range []string{"20261215120000-beta", "1.2.3-beta", "v1.2.3-beta", "V1.2.3-beta"} {
		if !betaTag.MatchString(tag) {
			t.Errorf("betaTag does not accept %q", tag)
		}
	}
	if !sameReleaseVersion("v1.2.3-beta", "V1.2.3-beta") {
		t.Error("SemVer beta aliases should identify the same release")
	}
}

func TestReleaseOrderingUsesVersionWithinFormatsAndPublicationAcrossFormats(t *testing.T) {
	if !releaseLess(Release{TagName: "1.2.9"}, Release{TagName: "V1.3.0"}) {
		t.Error("stable releases should use numeric SemVer ordering")
	}
	if !releaseLess(Release{TagName: "20261215120000-beta"}, Release{TagName: "20261215130000-beta"}) {
		t.Error("timestamp beta releases should use timestamp ordering")
	}
	if !releaseLess(Release{TagName: "v1.2.9-beta"}, Release{TagName: "V1.3.0-beta"}) {
		t.Error("SemVer beta releases should use numeric version ordering")
	}
	older := Release{TagName: "20261215130000-beta", PublishedAt: time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)}
	newer := Release{TagName: "1.2.3-beta", PublishedAt: time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)}
	if !releaseLess(older, newer) {
		t.Error("different beta formats should use publication time")
	}
}

func TestSelectReleaseRecognizesUnprefixedAndUppercaseStableTags(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	releases := []Release{
		{TagName: "V1.2.3", PublishedAt: now.Add(-2 * time.Hour)},
		{TagName: "1.3.0", PublishedAt: now.Add(-time.Hour)},
	}
	selected, err := selectRelease(releases, "v1.2.3", "stable", "", 0, false, now)
	if err != nil || selected == nil || selected.TagName != "1.3.0" {
		t.Fatalf("stable selection = %#v, %v; want unprefixed 1.3.0", selected, err)
	}
}

func TestIsReleaseNewerComparedUsesRunningReleasePublicationTime(t *testing.T) {
	current := Release{TagName: "v1.2.3", PublishedAt: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	candidate := Release{TagName: "20261215110000-beta", PublishedAt: time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)}
	newer, err := IsReleaseNewerCompared(candidate, current.TagName, &current, "1765000000")
	if err != nil || newer {
		t.Fatalf("candidate newer than running metadata = %v, %v; want false", newer, err)
	}
	newer, err = IsReleaseNewerCompared(candidate, current.TagName, nil, "1765000000")
	if err != nil || !newer {
		t.Fatalf("candidate newer than build epoch = %v, %v; want true", newer, err)
	}
}

func TestSelectReleaseAppliesChannelOrderingDeferralAndBuildEpoch(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	releases := []Release{
		{TagName: "v1.2.0", PublishedAt: now.Add(-40 * 24 * time.Hour)},
		{TagName: "v1.3.0", PublishedAt: now.Add(-5 * 24 * time.Hour)},
		{TagName: "20261215120000-beta", Prerelease: true, PublishedAt: now.Add(-2 * time.Hour)},
	}
	selected, err := selectRelease(releases, "v1.1.0", "stable", "", 30, true, now)
	if err != nil || selected == nil || selected.TagName != "v1.2.0" {
		t.Fatalf("scheduled stable selection = %#v, %v; want v1.2.0", selected, err)
	}
	selected, err = selectRelease(releases, "v1.2.0", "beta", "", 30, false, now)
	if err != nil || selected == nil || selected.TagName != "20261215120000-beta" {
		t.Fatalf("manual beta selection = %#v, %v; want beta candidate", selected, err)
	}
	buildEpoch := fmt.Sprint(now.Add(-3 * time.Hour).Unix())
	selected, err = selectRelease([]Release{{TagName: "devel", PublishedAt: now.Add(-90 * time.Minute)}}, "old-build", "devel", buildEpoch, 365, true, now)
	if err != nil || selected == nil || selected.TagName != "devel" {
		t.Fatalf("devel selection = %#v, %v; want newer rolling release", selected, err)
	}
	selected, err = selectRelease([]Release{{TagName: "devel", PublishedAt: now.Add(-150 * time.Minute)}}, "old-build", "devel", buildEpoch, 0, false, now)
	if err != nil || selected != nil {
		t.Fatalf("devel selection accepted a release inside the one-hour threshold: %#v, %v", selected, err)
	}
}

func TestFetchReleasesPaginatesAndRejectsExcessiveHistory(t *testing.T) {
	pageCalls := 0
	client := Client{Owner: "example", Repository: "app", UserAgent: "app/test"}
	httpClient := &http.Client{Transport: releaseRoundTripper(func(request *http.Request) (*http.Response, error) {
		pageCalls++
		if request.URL.Query().Get("per_page") != "100" {
			return releaseResponse(http.StatusBadRequest, "bad page size"), nil
		}
		if request.URL.Query().Get("page") == "1" {
			first := make([]Release, 100)
			for index := range first {
				first[index] = Release{TagName: fmt.Sprintf("v1.0.%d", index), PublishedAt: time.Now().UTC()}
			}
			data, _ := json.Marshal(first)
			return releaseResponse(http.StatusOK, string(data)), nil
		}
		return releaseResponse(http.StatusOK, `[{"tag_name":"v2.0.0","published_at":"2026-01-01T00:00:00Z"}]`), nil
	})}
	releases, err := client.fetchReleases(context.Background(), httpClient)
	if err != nil || len(releases) != 101 || pageCalls != 2 || releases[100].TagName != "v2.0.0" {
		t.Fatalf("paginated releases = %d entries, %d requests, %v", len(releases), pageCalls, err)
	}
	pageCalls = 0
	httpClient.Transport = releaseRoundTripper(func(request *http.Request) (*http.Response, error) {
		pageCalls++
		data, _ := json.Marshal(make([]Release, 100))
		return releaseResponse(http.StatusOK, string(data)), nil
	})
	if _, err := client.fetchReleases(context.Background(), httpClient); err == nil || pageCalls != 20 {
		t.Fatalf("unbounded release history error = %v after %d requests", err, pageCalls)
	}
}

func TestCheckTreatsNotFoundAsNoReleases(t *testing.T) {
	client := Client{HTTP: &http.Client{Transport: releaseRoundTripper(func(*http.Request) (*http.Response, error) {
		return releaseResponse(http.StatusNotFound, ""), nil
	})}, Owner: "example", Repository: "app", UserAgent: "app/test"}
	result, err := client.Check(context.Background(), "v1.2.3", "stable", "", 0, false)
	if err != nil || result.Available || result.Latest != "v1.2.3" {
		t.Fatalf("Check() = %#v, %v; want current release", result, err)
	}
}

func TestFindReleaseRequiresOneExactPublishedTag(t *testing.T) {
	response := `[{"tag_name":"v1.2.3","published_at":"2026-12-01T00:00:00Z"}]`
	client := Client{HTTP: &http.Client{Transport: releaseRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "api.github.com" || request.URL.Path != "/repos/example/app/releases" {
			return releaseResponse(http.StatusBadRequest, "unexpected URL"), nil
		}
		return releaseResponse(http.StatusOK, response), nil
	})}, Owner: "example", Repository: "app", UserAgent: "app/test"}
	release, err := client.FindRelease(context.Background(), "v1.2.3")
	if err != nil || release.TagName != "v1.2.3" {
		t.Fatalf("FindRelease() = %#v, %v", release, err)
	}
	if _, err := client.FindRelease(context.Background(), "v1.2.4"); err == nil {
		t.Fatal("FindRelease accepted an absent release tag")
	}
	response = `[{"tag_name":"v1.2.3","published_at":"2026-12-01T00:00:00Z"},{"tag_name":"v1.2.3","published_at":"2026-12-02T00:00:00Z"}]`
	if _, err := client.FindRelease(context.Background(), "v1.2.3"); err == nil {
		t.Fatal("FindRelease accepted an ambiguous exact tag")
	}
}

func TestReleaseDigestUsesUniqueOfficialChecksumAsset(t *testing.T) {
	binary := []byte("verified update")
	digest := sha256.Sum256(binary)
	assetName := "casanon-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksum := hex.EncodeToString(digest[:])
	manifest := checksum + "  " + assetName + "\n"
	client := Client{HTTP: &http.Client{Transport: releaseRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/checksums" {
			return releaseResponse(http.StatusNotFound, ""), nil
		}
		return releaseResponse(http.StatusOK, manifest), nil
	})}}
	release := Release{TagName: "v1.2.3", Assets: []Asset{{Name: assetName, BrowserDownloadURL: "https://assets.example/binary"}, {Name: "sha256.txt", BrowserDownloadURL: "https://assets.example/checksums"}}}
	got, err := client.ReleaseDigest(context.Background(), release, assetName)
	if err != nil || got != checksum {
		t.Fatalf("ReleaseDigest() = %q, %v; want %q", got, err, checksum)
	}
	release.Assets = append(release.Assets, Asset{Name: "sha256.txt", BrowserDownloadURL: "https://assets.example/other-checksums"})
	if _, err := client.ReleaseDigest(context.Background(), release, assetName); err == nil {
		t.Fatal("ReleaseDigest accepted duplicate manifest assets")
	}
	manifest += checksum + "  " + assetName + "\n"
	release.Assets = release.Assets[:2]
	if _, err := client.ReleaseDigest(context.Background(), release, assetName); err == nil {
		t.Fatal("ReleaseDigest accepted duplicate checksum rows")
	}
}

func TestDownloadVerifiedChecksManifestAndWritesPrivateStage(t *testing.T) {
	binary := []byte("new executable")
	digest := sha256.Sum256(binary)
	assetName := "casanon-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	manifest := hex.EncodeToString(digest[:]) + "  " + assetName + "\n"
	client := Client{HTTP: &http.Client{Transport: releaseRoundTripper(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case "/checksums":
			return releaseResponse(http.StatusOK, manifest), nil
		case "/binary":
			return releaseResponse(http.StatusOK, string(binary)), nil
		default:
			return releaseResponse(http.StatusNotFound, ""), nil
		}
	})}, UserAgent: "app/test"}
	release := Release{TagName: "v1.2.3", Assets: []Asset{{Name: assetName, BrowserDownloadURL: "https://assets.example/binary"}, {Name: "sha256.txt", BrowserDownloadURL: "https://assets.example/checksums"}}}
	directory := t.TempDir()
	path, err := client.DownloadVerified(context.Background(), release, "casanon", directory)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != string(binary) {
		t.Fatalf("staged binary contents = %q, %v", contents, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("staged binary mode = %v; want 0700", info.Mode().Perm())
	}
	if version, err := ReadStagedVersion(filepath.Join(directory, "casanon.version")); err != nil || version != "v1.2.3" {
		t.Fatalf("staged version = %q, %v; want v1.2.3", version, err)
	}
	client.HTTP.Transport = releaseRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/checksums" {
			return releaseResponse(http.StatusOK, strings.Repeat("0", 64)+"  "+assetName+"\n"), nil
		}
		return releaseResponse(http.StatusOK, string(binary)), nil
	})
	if _, err := client.DownloadVerified(context.Background(), release, "casanon", t.TempDir()); err == nil {
		t.Fatal("DownloadVerified accepted a binary with a mismatched checksum")
	}
}
