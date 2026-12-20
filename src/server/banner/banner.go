package banner

import (
	"net"
	"strings"

	common "github.com/webappsgo/casanon/src/common/banner"
	"github.com/webappsgo/casanon/src/common/i18n"
)

// ServerBannerInfo contains values resolved by the startup flow.
type ServerBannerInfo struct {
	AppName, Version, AppMode, StartupDatetime          string
	URLs                                                []string
	OnionURL, I2PURL, SMTPAddress, AdminToken, SetupURL string
	RunUser, RunGroup, GlobalIP, Port, Lang             string
	ForceColor                                          *bool
}

// Build creates the server's ordered startup banner.
func Build(info ServerBannerInfo) common.Banner {
	t := func(key string) string { return i18n.T(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	if strings.HasPrefix(info.AppMode, "debug") {
		modeIcon = "🐛"
	}
	lines := []common.Line{
		{Icon: "🚀", Plain: info.AppName + ": " + info.Version},
		{Icon: modeIcon, Plain: t("cli.running_in_mode_label") + ": " + info.AppMode},
		{Icon: "👤", Plain: t("cli.banner_running_as_label") + ": " + strings.TrimSpace(info.RunUser+" "+info.RunGroup)},
	}
	if info.GlobalIP != "" {
		lines = append(lines, common.Line{Icon: "📡", Plain: t("cli.banner_listening_label") + ": " + net.JoinHostPort(info.GlobalIP, info.Port)})
	}
	if info.OnionURL != "" {
		lines = append(lines, common.Line{Icon: "🧅", Plain: info.OnionURL})
	}
	if info.I2PURL != "" {
		lines = append(lines, common.Line{Icon: "🔗", Plain: info.I2PURL})
	}
	if info.SMTPAddress != "" {
		lines = append(lines, common.Line{Icon: "📧", Plain: t("cli.banner_smtp_label") + ": " + info.SMTPAddress})
	}
	for _, url := range info.URLs {
		lines = append(lines, common.Line{Icon: "🌐", Plain: url})
	}
	if info.AdminToken != "" {
		lines = append(lines, common.Line{Icon: "🔑", Plain: t("cli.banner_admin_token_label") + ": " + info.AdminToken + " (" + t("cli.banner_shown_once") + ")"})
	}
	lines = append(lines, common.Line{Icon: "✅", Plain: t("cli.banner_started_label") + " " + info.StartupDatetime})
	micro := info.AppName
	if len(info.URLs) != 0 {
		micro += " " + info.URLs[0]
	}
	b := common.Banner{Groups: [][]common.Line{lines}, Micro: micro, SmallToken: info.AdminToken, ForceColor: info.ForceColor}
	if info.SetupURL != "" {
		b.After = append(b.After, t("cli.banner_setup_url_label")+": "+info.SetupURL)
	}
	return b
}

// Print writes the fully prepared startup banner.
func Print(info ServerBannerInfo) error { return common.Print(Build(info)) }
