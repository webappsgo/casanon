package banner

import (
	"strings"
	"testing"
)

func TestBuildOrdersServerBannerLinesAndDisclosure(t *testing.T) {
	info := ServerBannerInfo{
		AppName: "Casanon", Version: "1.2.3", AppMode: "production", StartupDatetime: "December 20, 2026 at 12:00:00 EST",
		URLs: []string{"https://example.test"}, OnionURL: "http://test.onion", I2PURL: "http://test.b32.i2p",
		AdminToken: "generated-secret", SetupURL: "https://example.test/server/admin/setup", RunUser: "svc", RunGroup: "svc", Lang: "en",
		GlobalIP: "2001:db8::1", Port: "8080",
	}
	b := Build(info)
	if len(b.Groups) != 1 || len(b.Groups[0]) != 9 {
		t.Fatalf("banner line count = %d", len(b.Groups[0]))
	}
	if b.Groups[0][0].Plain != "Casanon: 1.2.3" || b.Groups[0][1].Plain != "mode: production" || b.Groups[0][2].Plain != "running as: svc svc" {
		t.Fatalf("unexpected banner header lines: %#v", b.Groups[0][:3])
	}
	if b.Groups[0][3].Plain != "listening on: [2001:db8::1]:8080" || b.Groups[0][4].Plain != info.OnionURL || b.Groups[0][5].Plain != info.I2PURL || b.Groups[0][6].Plain != info.URLs[0] {
		t.Fatalf("unexpected optional banner line order: %#v", b.Groups[0][3:7])
	}
	if !strings.Contains(b.Groups[0][7].Plain, "generated-secret") || b.Groups[0][8].Plain != "started on "+info.StartupDatetime || b.SmallToken != "generated-secret" {
		t.Fatal("generated token was not attached to disclosure layouts")
	}
	if len(b.After) != 1 || !strings.Contains(b.After[0], info.SetupURL) {
		t.Fatalf("setup URL after-lines = %#v", b.After)
	}
	withoutToken := Build(ServerBannerInfo{AppName: "Casanon", Version: "1.2.3"})
	for _, line := range withoutToken.Groups[0] {
		if strings.Contains(line.Plain, "token") {
			t.Fatal("existing token was exposed")
		}
	}
}
