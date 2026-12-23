package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"net/mail"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/scheduler"
	"github.com/webappsgo/casanon/src/storage"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

func validAdminUsername(value string) bool {
	return usernamePattern.MatchString(value) && !storage.ReservedAdminUsername(value)
}

var dummyPasswordHash struct {
	sync.Once
	value string
	err   error
}

func (s *Server) registerAuthRoutes() {
	s.register("GET /server/auth/login", s.loginPage)
	s.register("POST /server/auth/login", s.login)
	s.register("GET /server/auth/password/forgot", s.passwordForgotPage)
	s.register("POST /server/auth/password/forgot", s.passwordForgotSubmit)
	s.register("GET /server/auth/password/reset/{token}", s.passwordResetPage)
	s.register("POST /server/auth/password/reset/{token}", s.passwordResetSubmit)
	s.register("POST /api/v1/server/auth/password/forgot", s.passwordForgotAPI)
	s.register("POST /api/v1/server/auth/password/reset", s.passwordResetAPI)
	s.register("POST /api/v1/server/auth/login", s.loginAPI)
	s.register("POST /api/v1/server/auth/2fa", s.loginTwoFactorAPI)
	s.register("POST /api/v1/server/auth/recovery/use", s.loginRecoveryAPI)
	s.register("GET /api/v1/server/auth/check", s.authCheckAPI)
	s.register("GET /server/auth/2fa", s.loginTwoFactorPage)
	s.register("POST /server/auth/2fa", s.loginTwoFactorSubmit)
	s.register("POST /server/auth/recovery/use", s.loginRecoverySubmit)
	s.register("POST /server/auth/logout", s.logout)
	s.register("GET /server/auth/oidc/{provider}", s.externalOIDCStart)
	s.register("GET /server/auth/oidc/{provider}/callback", s.externalOIDCCallback)
	s.register("POST /server/auth/oidc/{provider}/backchannel-logout", s.oidcBackchannelLogout)
	s.register("GET /server/auth/ldap/{provider}", s.externalLDAPPage)
	s.register("POST /server/auth/ldap/{provider}", s.externalLDAPLogin)
	s.register("GET /server/auth/saml/{provider}", s.externalSAMLStart)
	s.register("POST /server/auth/saml/{provider}/acs", s.externalSAMLCallback)
	s.register("GET /server/auth/saml/{provider}/metadata", s.externalSAMLMetadata)
	s.register("GET /server/auth/external/username", s.externalUsernamePage)
	s.register("POST /server/auth/external/username", s.externalUsernameSubmit)
	if s.adminPath == "" {
		s.adminPath = "administration"
	}
	adminRoot := "/server/" + s.adminPath
	adminAPIRoot := "/api/v1/server/" + s.adminPath
	s.register("GET "+adminAPIRoot+"/security/auth", s.adminAuthSettingsAPI)
	s.register("PATCH "+adminAPIRoot+"/security/auth", s.adminAuthSettingsAPI)
	providerRoot := adminAPIRoot + "/security/auth/{family}/providers"
	s.register("GET "+providerRoot, s.adminAuthProviderAPI)
	s.register("POST "+providerRoot, s.adminAuthProviderAPI)
	s.register("GET "+providerRoot+"/{provider}", s.adminAuthProviderAPI)
	s.register("PATCH "+providerRoot+"/{provider}", s.adminAuthProviderAPI)
	s.register("DELETE "+providerRoot+"/{provider}", s.adminAuthProviderAPI)
	s.register("POST "+providerRoot+"/{provider}/test", s.adminAuthProviderTestAPI)
	s.register("GET "+adminAPIRoot+"/security/auth/saml/providers/{provider}/metadata", s.adminAuthProviderMetadataAPI)
	s.register("POST "+adminAPIRoot+"/security/auth/saml/providers/{provider}/certificate", s.adminAuthProviderCertificateAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/totp/setup", s.adminTOTPSetupAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/totp/verify", s.adminTOTPVerifyAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/totp/disable", s.adminTOTPDisableAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/totp/recovery-keys", s.adminRecoveryKeysAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/reauthenticate/passkey/challenge", s.adminReauthPasskeyChallengeAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/recovery-keys/ack", s.adminRecoveryAcknowledgeAPI)
	s.register("GET "+adminAPIRoot+"/{username}/profile/security", s.adminProfileSecurityAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/passkey/setup", s.adminPasskeySetupAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/security/passkey/register", s.adminPasskeyRegisterAPI)
	s.register("PATCH "+adminAPIRoot+"/{username}/profile/security/passkey/{id}", s.adminPasskeyManagementAPI)
	s.register("DELETE "+adminAPIRoot+"/{username}/profile/security/passkey/{id}", s.adminPasskeyManagementAPI)
	s.register("POST /api/v1/server/auth/passkey/challenge", s.passkeyLoginChallengeAPI)
	s.register("POST /api/v1/server/auth/passkey/verify", s.passkeyLoginVerifyAPI)
	s.register("GET /server/auth/passkey", s.passkeyLoginPage)
	s.register("POST /server/auth/passkey/challenge", s.passkeyLoginChallengePage)
	s.register("POST /server/auth/passkey/verify", s.passkeyLoginVerifyPage)
	s.register("GET "+adminRoot, s.adminRoot)
	s.register("GET "+adminRoot+"/{admin_username}/profile/security", s.adminSubpath)
	s.register("GET "+adminRoot+"/{admin_username}/notifications", s.adminSubpath)
	s.register("GET "+adminRoot+"/{admin_username}/preferences", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/preferences", s.adminSubpath)
	s.register("GET "+adminRoot+"/{admin_username}/notifications/preferences", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/notifications/{notification_id}/read", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/notifications/read-all", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/notifications/clear", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/notifications/preferences", s.adminSubpath)
	s.register("GET "+adminRoot+"/{admin_username}/profile/security/passkey/setup", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/password", s.adminSubpath)
	s.register("GET "+adminRoot+"/{admin_username}/profile/security/totp/setup", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/totp/setup", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/totp/verify", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/recovery-keys/ack", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/totp/disable", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/totp/recovery-keys", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/reauthenticate/passkey/challenge", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/passkey/{id}/rename", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/passkey/{id}/delete", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/passkey/setup", s.adminSubpath)
	s.register("POST "+adminRoot+"/{admin_username}/profile/security/passkey/register", s.adminSubpath)
	s.register("GET "+adminRoot+"/security/policy", s.adminSubpath)
	s.register("POST "+adminRoot+"/security/policy", s.adminSubpath)
	s.register("POST "+adminRoot+"/security/policy/reset", s.adminSubpath)
	s.register("POST "+adminRoot+"/network/i2p/restart", s.adminI2PRestartPage)
	s.register("POST "+adminRoot+"/network/i2p/regenerate", s.adminI2PRegeneratePage)
	s.register("POST "+adminRoot+"/network/geoip/update", s.adminGeoIPUpdatePage)
	s.register("POST "+adminRoot+"/network/blocklists/update", s.adminBlocklistsUpdatePage)
	s.register("POST "+adminRoot+"/network/blocklists/update/{id}", s.adminBlocklistsUpdatePage)
	s.register("POST "+adminRoot+"/network/blocklists", s.adminBlocklistsSettingsPage)
	s.register("GET "+adminRoot+"/security", s.adminSecurityOverviewPageRoute)
	s.register("GET "+adminRoot+"/security/allowlist", s.adminSecurityAllowlistPageRoute)
	s.register("POST "+adminRoot+"/security/allowlist", s.adminSecurityAllowlistActionPage)
	s.register("POST "+adminRoot+"/security/allowlist/check", s.adminSecurityAllowlistActionPage)
	s.register("POST "+adminRoot+"/security/allowlist/{id}/delete", s.adminSecurityAllowlistActionPage)
	s.register("POST "+adminRoot+"/network/blocklists/sources", s.addBlocklistSourceForm)
	s.register("POST "+adminRoot+"/network/blocklists/sources/{id}", s.updateBlocklistSourceForm)
	s.register("POST "+adminRoot+"/network/blocklists/sources/{id}/remove", s.removeBlocklistSourceForm)
	s.register("GET "+adminRoot+"/security/blocked-ips", s.adminBlockedIPsPageRoute)
	s.register("GET "+adminRoot+"/security/blocked-ips/{ip}", s.adminBlockedIPDetailsPageRoute)
	s.register("POST "+adminRoot+"/security/blocked-ips", s.adminBlockedIPActionPage)
	s.register("POST "+adminRoot+"/security/blocked-ips/expired/delete", s.adminBlockedIPActionPage)
	s.register("POST "+adminRoot+"/security/blocked-ips/bulk", s.adminBlockedIPActionPage)
	s.register("POST "+adminRoot+"/security/blocked-ips/{ip}/delete", s.adminBlockedIPActionPage)
	s.register("POST "+adminRoot+"/security/blocked-ips/{ip}/extend", s.adminBlockedIPActionPage)
	s.register("POST "+adminRoot+"/security/blocked-ips/{ip}/permanent", s.adminBlockedIPActionPage)
	s.register("GET "+adminRoot+"/security/locked-accounts", s.adminLockedAccountsPageRoute)
	s.register("POST "+adminRoot+"/security/locked-accounts/{kind}/{id}/unlock", s.adminLockedAccountsPageAction)
	s.register("POST "+adminRoot+"/admins/invite", s.adminInviteCreatePageRoute)
	s.register("GET "+adminRoot+"/admins/invite", s.adminInviteGetMethodNotAllowed)
	s.register("POST "+adminRoot+"/admins/invites/{id}/revoke", s.adminInviteRevokePageRoute)
	s.register("POST "+adminRoot+"/admins/manage", s.adminManagePageRoute)
	s.register("GET "+adminRoot+"/database", s.adminDatabasePage)
	s.register("POST "+adminRoot+"/database", s.adminDatabasePage)
	s.register("POST "+adminRoot+"/database/test", s.adminDatabasePage)
	s.register("POST "+adminRoot+"/scheduler/{id}/run", s.adminSchedulerRunNow)
	s.register("POST "+adminRoot+"/scheduler/{id}", s.adminSchedulerSettings)
	s.register("POST "+adminRoot+"/scheduler/{id}/enable", s.adminSchedulerEnable)
	s.register("POST "+adminRoot+"/scheduler/{id}/disable", s.adminSchedulerDisable)
	s.register("GET "+adminRoot+"/logs/{type}", s.adminLogDetailPage)
	s.register("GET "+adminRoot+"/logs/{type}/download", s.adminLogDownload)
	s.register("POST "+adminRoot+"/logs/{type}/clear", s.adminLogClear)
	s.register("GET "+adminRoot+"/pages/help", s.adminHelpPage)
	s.register("GET "+adminRoot+"/pages", s.adminContentIndexPage)
	s.register("POST "+adminRoot+"/pages/help", s.saveAdminHelpPage)
	s.register("GET "+adminRoot+"/pages/contact", s.adminContactPage)
	s.register("POST "+adminRoot+"/pages/contact", s.saveAdminContactPage)
	s.register("GET "+adminRoot+"/pages/{page}", s.adminContentPage)
	s.register("POST "+adminRoot+"/pages/{page}", s.saveAdminContentPage)
	s.register("POST "+adminRoot+"/pages/{page}/delete", s.resetAdminContentPage)
	s.register("POST "+adminRoot+"/pages/{page}/preview", s.previewAdminContentPage)
	s.register("GET "+adminRoot+"/footer", s.adminFooterPage)
	s.register("POST "+adminRoot+"/footer", s.saveAdminFooterPage)
	s.register("GET "+adminRoot+"/web/security", s.adminWebSecurityRoute)
	s.register("POST "+adminRoot+"/web/security", s.adminWebSecurityRoute)
	s.register("GET "+adminRoot+"/url", s.adminURLDetectionPage)
	s.register("POST "+adminRoot+"/url", s.adminURLDetectionPage)
	s.register("GET "+adminAPIRoot+"/url/settings", s.adminURLDetectionSettingsAPI)
	s.register("PATCH "+adminAPIRoot+"/url/settings", s.adminURLDetectionSettingsAPI)
	s.register("GET "+adminAPIRoot+"/web/security", s.adminWebSecurityAPI)
	s.register("PATCH "+adminAPIRoot+"/web/security", s.adminWebSecurityAPI)
	s.register("GET "+adminAPIRoot+"/web/security/preview", s.adminWebSecurityPreviewAPI)
	s.register("GET "+adminAPIRoot+"/logs", s.adminLogListAPI)
	s.register("GET "+adminAPIRoot+"/logs/{type}", s.adminLogEntriesAPI)
	s.register("GET "+adminAPIRoot+"/logs/{type}/download", s.adminLogDownloadAPI)
	s.register("DELETE "+adminAPIRoot+"/logs/{type}", s.adminLogClearAPI)
	s.register("GET "+adminAPIRoot+"/network", s.adminNetworkAPI)
	s.register("PATCH "+adminAPIRoot+"/network", s.adminNetworkAPI)
	s.register("GET "+adminAPIRoot+"/network/tor", s.adminTorStatusAPI)
	s.register("GET "+adminAPIRoot+"/network/i2p", s.adminI2PAPI)
	s.register("PATCH "+adminAPIRoot+"/network/i2p", s.adminI2PAPI)
	s.register("POST "+adminAPIRoot+"/network/i2p/validate", s.adminI2PAPI)
	s.register("POST "+adminAPIRoot+"/network/i2p/restart", s.adminI2PRestartAPI)
	s.register("POST "+adminAPIRoot+"/network/i2p/regenerate", s.adminI2PRegenerateAPI)
	s.register("GET "+adminAPIRoot+"/network/geoip", s.adminGeoIPAPI)
	s.register("PATCH "+adminAPIRoot+"/network/geoip", s.adminGeoIPAPI)
	s.register("POST "+adminAPIRoot+"/network/geoip/update", s.adminGeoIPUpdateAPI)
	s.register("GET "+adminAPIRoot+"/network/blocklists", s.adminBlocklistsAPI)
	s.register("PATCH "+adminAPIRoot+"/network/blocklists", s.adminBlocklistsAPI)
	s.register("POST "+adminAPIRoot+"/network/blocklists/sources", s.adminBlocklistsAPI)
	s.register("PATCH "+adminAPIRoot+"/network/blocklists/sources/{id}", s.adminBlocklistsAPI)
	s.register("DELETE "+adminAPIRoot+"/network/blocklists/sources/{id}", s.adminBlocklistsAPI)
	s.register("POST "+adminAPIRoot+"/network/blocklists/update", s.adminBlocklistsAPI)
	s.register("POST "+adminAPIRoot+"/network/blocklists/update/{id}", s.adminBlocklistsAPI)
	s.register("GET "+adminAPIRoot+"/network/blocklists/stats", s.adminBlocklistsAPI)
	s.register("GET "+adminAPIRoot+"/network/blocklists/check/{ip}", s.adminBlocklistsAPI)
	s.register("GET "+adminAPIRoot+"/security/blocked-ips", s.adminBlockedIPsAPI)
	s.register("GET "+adminAPIRoot+"/security/allowlist", s.adminSecurityAllowlistAPI)
	s.register("POST "+adminAPIRoot+"/security/allowlist", s.adminSecurityAllowlistAPI)
	s.register("GET "+adminAPIRoot+"/security/allowlist/check/{ip}", s.adminSecurityAllowlistAPI)
	s.register("DELETE "+adminAPIRoot+"/security/allowlist/{id}", s.adminSecurityAllowlistAPI)
	s.register("POST "+adminAPIRoot+"/security/blocked-ips", s.adminBlockedIPsAPI)
	s.register("POST "+adminAPIRoot+"/security/blocked-ips/bulk", s.adminBlockedIPsAPI)
	s.register("GET "+adminAPIRoot+"/security/blocked-ips/export", s.adminBlockedIPsAPI)
	s.register("DELETE "+adminAPIRoot+"/security/blocked-ips/expired", s.adminBlockedIPsAPI)
	s.register("GET "+adminAPIRoot+"/security/blocked-ips/{ip}", s.adminBlockedIPsAPI)
	s.register("DELETE "+adminAPIRoot+"/security/blocked-ips/{ip}", s.adminBlockedIPsAPI)
	s.register("PATCH "+adminAPIRoot+"/security/blocked-ips/{ip}", s.adminBlockedIPsAPI)
	s.register("GET "+adminAPIRoot+"/security/locked-accounts", s.adminLockedAccountsAPI)
	s.register("DELETE "+adminAPIRoot+"/security/locked-accounts/{kind}/{id}", s.adminLockedAccountsAPI)
	s.register("GET "+adminAPIRoot+"/security/ratelimit", s.adminRateLimitAPI)
	s.register("PATCH "+adminAPIRoot+"/security/ratelimit", s.adminRateLimitAPI)
	s.register("GET "+adminAPIRoot+"/security/settings", s.adminSecuritySettingsAPI)
	s.register("PATCH "+adminAPIRoot+"/security/settings", s.adminSecuritySettingsAPI)
	s.register("GET "+adminAPIRoot+"/security/policy", s.adminDisclosurePolicyAPI)
	s.register("PUT "+adminAPIRoot+"/security/policy", s.adminDisclosurePolicyAPI)
	s.register("DELETE "+adminAPIRoot+"/security/policy", s.adminDisclosurePolicyAPI)
	s.register("PATCH "+adminAPIRoot+"/network/tor", s.adminTorActionAPI)
	s.register("POST "+adminAPIRoot+"/network/tor/validate", s.adminTorActionAPI)
	s.register("POST "+adminAPIRoot+"/network/tor/regenerate", s.adminTorActionAPI)
	s.register("POST "+adminAPIRoot+"/network/tor/restart", s.adminTorActionAPI)
	s.register("GET "+adminAPIRoot+"/network/tor/vanity", s.adminTorVanityStatusAPI)
	s.register("POST "+adminAPIRoot+"/network/tor/vanity", s.adminTorActionAPI)
	s.register("DELETE "+adminAPIRoot+"/network/tor/vanity", s.adminTorActionAPI)
	s.register("POST "+adminAPIRoot+"/network/tor/vanity/apply", s.adminTorActionAPI)
	s.register("POST "+adminAPIRoot+"/network/tor/import", s.adminTorActionAPI)
	s.register("GET "+adminAPIRoot+"/settings", s.adminServerSettingsAPI)
	s.register("PATCH "+adminAPIRoot+"/settings", s.adminServerSettingsAPI)
	s.register("PUT "+adminAPIRoot+"/settings/database", s.adminDatabaseSettingsAPI)
	s.register("POST "+adminAPIRoot+"/settings/database/test", s.adminDatabaseSettingsAPI)
	s.register("GET "+adminAPIRoot+"/privacy", s.adminPrivacyAPI)
	s.register("PATCH "+adminAPIRoot+"/privacy", s.adminPrivacyAPI)
	s.register("GET "+adminAPIRoot+"/ssl", s.adminSSLAPI)
	s.register("PATCH "+adminAPIRoot+"/ssl", s.adminSSLAPI)
	s.register("POST "+adminAPIRoot+"/ssl/renew", s.adminSSLRenewAPI)
	s.register("GET "+adminAPIRoot+"/email", s.adminEmailAPI)
	s.register("PATCH "+adminAPIRoot+"/email", s.adminEmailAPI)
	s.register("POST "+adminAPIRoot+"/email/test", s.adminEmailTestAPI)
	s.register("GET "+adminAPIRoot+"/email/templates", s.adminEmailTemplatesAPI)
	s.register("GET "+adminAPIRoot+"/email/templates/{name}", s.adminEmailTemplateAPI)
	s.register("PUT "+adminAPIRoot+"/email/templates/{name}", s.adminEmailTemplateAPI)
	s.register("POST "+adminAPIRoot+"/email/templates/{name}/reset", s.adminEmailTemplateResetAPI)
	s.register("POST "+adminAPIRoot+"/email/templates/{name}/preview", s.adminEmailTemplatePreviewAPI)
	s.register("POST "+adminAPIRoot+"/email/templates/{name}/test", s.adminEmailTemplateTestAPI)
	s.register("POST "+adminRoot+"/email/test", s.adminEmailTestPage)
	s.register("POST "+adminRoot+"/backup", s.adminBackupCreatePage)
	s.register("POST "+adminRoot+"/backup/test", s.adminBackupTestPage)
	s.register("POST "+adminRoot+"/backup/restore", s.adminBackupRestorePage)
	s.register("POST "+adminRoot+"/backup/settings", s.adminBackupSettingsPage)
	s.register("POST "+adminRoot+"/backup/password", s.adminBackupPasswordPage)
	s.register("POST "+adminRoot+"/backup/password/remove", s.adminBackupPasswordRemovePage)
	s.register("POST "+adminRoot+"/backup/{id}/delete", s.adminBackupDeletePage)
	s.register("GET "+adminRoot+"/email/templates", s.adminEmailTemplatesPage)
	s.register("GET "+adminRoot+"/email/templates/{name}", s.adminEmailTemplatePage)
	s.register("POST "+adminRoot+"/email/templates/{name}", s.adminEmailTemplateSavePage)
	s.register("POST "+adminRoot+"/email/templates/{name}/reset", s.adminEmailTemplateResetPage)
	s.register("GET "+adminAPIRoot+"/metrics", s.adminMetricsAPI)
	s.register("PATCH "+adminAPIRoot+"/metrics", s.adminMetricsAPI)
	s.register("GET "+adminAPIRoot+"/notifications", s.adminNotificationsAPI)
	s.register("PATCH "+adminAPIRoot+"/notifications", s.adminNotificationsAPI)
	s.register("GET "+adminAPIRoot+"/{admin_username}/notifications", s.adminPersonalNotificationAPIFallback)
	s.register("DELETE "+adminAPIRoot+"/{admin_username}/notifications", s.adminPersonalNotificationAPIFallback)
	s.register("POST "+adminAPIRoot+"/{admin_username}/notifications/{notification_id}/read", s.adminPersonalNotificationAPIFallback)
	s.register("POST "+adminAPIRoot+"/{admin_username}/notifications/read-all", s.adminPersonalNotificationAPIFallback)
	s.register("GET "+adminAPIRoot+"/{admin_username}/notifications/preferences", s.adminPersonalNotificationAPIFallback)
	s.register("PATCH "+adminAPIRoot+"/{admin_username}/notifications/preferences", s.adminPersonalNotificationAPIFallback)
	s.register("GET "+adminAPIRoot+"/{admin_username}/preferences", s.adminPersonalNotificationAPIFallback)
	s.register("PATCH "+adminAPIRoot+"/{admin_username}/preferences", s.adminPersonalNotificationAPIFallback)
	s.mux.HandleFunc("GET "+adminRoot+"/{path...}", s.adminSubpath)
	s.mux.HandleFunc("POST "+adminRoot+"/{path...}", s.adminSubpath)
	s.mux.HandleFunc("GET "+adminAPIRoot+"/{path...}", s.adminPersonalNotificationAPIFallback)
	s.mux.HandleFunc("POST "+adminAPIRoot+"/{path...}", s.adminPersonalNotificationAPIFallback)
	s.mux.HandleFunc("PATCH "+adminAPIRoot+"/{path...}", s.adminPersonalNotificationAPIFallback)
	s.mux.HandleFunc("DELETE "+adminAPIRoot+"/{path...}", s.adminPersonalNotificationAPIFallback)
	s.register("GET "+adminAPIRoot+"/admins/count", s.adminInviteCountAPI)
	s.register("POST "+adminAPIRoot+"/admins/invite", s.adminInvitesAPI)
	s.register("GET "+adminAPIRoot+"/admins/invites", s.adminInvitesAPI)
	s.register("DELETE "+adminAPIRoot+"/admins/invites/{id}", s.revokeAdminInviteAPI)
	s.register("DELETE "+adminAPIRoot+"/admins/{username}", s.deleteManagedAdminAPI)
	s.register("POST "+adminAPIRoot+"/admins/{username}/disable", s.adminManageAPI)
	s.register("POST "+adminAPIRoot+"/admins/{username}/enable", s.adminManageAPI)
	s.register("GET "+adminAPIRoot+"/pages/help", s.adminHelpContentAPI)
	s.register("PATCH "+adminAPIRoot+"/pages/help", s.adminHelpContentAPI)
	s.register("GET "+adminAPIRoot+"/pages/contact", s.adminContactSettingsAPI)
	s.register("PATCH "+adminAPIRoot+"/pages/contact", s.adminContactSettingsAPI)
	s.register("GET "+adminAPIRoot+"/pages/{page}", s.adminContentAPI)
	s.register("PATCH "+adminAPIRoot+"/pages/{page}", s.adminContentAPI)
	s.register("DELETE "+adminAPIRoot+"/pages/{page}", s.adminContentResetAPI)
	s.register("POST "+adminAPIRoot+"/pages/{page}/preview", s.adminContentPreviewAPI)
	s.register("GET "+adminAPIRoot+"/footer", s.adminFooterAPI)
	s.register("PATCH "+adminAPIRoot+"/footer", s.adminFooterAPI)
	s.register("GET "+adminAPIRoot+"/announcements", s.adminAnnouncementsAPI)
	s.register("PATCH "+adminAPIRoot+"/announcements", s.adminAnnouncementsAPI)
	s.register("GET "+adminRoot+"/announcements", s.adminAnnouncementsPage)
	s.register("POST "+adminRoot+"/announcements", s.saveAdminAnnouncementsPage)
	s.register("GET "+adminRoot+"/branding", s.adminBrandingPage)
	s.register("POST "+adminRoot+"/branding", s.saveAdminBrandingPage)
	s.register("GET "+adminRoot+"/seo", s.adminSEOPage)
	s.register("POST "+adminRoot+"/seo", s.saveAdminBrandingPage)
	s.register("GET "+adminAPIRoot+"/branding", s.adminBrandingAPI)
	s.register("PATCH "+adminAPIRoot+"/branding", s.adminBrandingAPI)
	s.register("GET "+adminAPIRoot+"/security/tokens", s.adminTokensAPI)
	s.register("POST "+adminAPIRoot+"/security/tokens/{id}/rotate", s.adminTokenRotateAPI)
	s.register("DELETE "+adminAPIRoot+"/security/tokens/{id}", s.adminTokenRevokeAPI)
	s.register("GET "+adminAPIRoot+"/scheduler", s.adminSchedulerListAPI)
	s.register("GET "+adminAPIRoot+"/backup", s.adminBackupListAPI)
	s.register("GET "+adminAPIRoot+"/updates", s.adminUpdatesAPI)
	s.register("PATCH "+adminAPIRoot+"/updates", s.adminUpdatesAPI)
	s.register("POST "+adminAPIRoot+"/updates/check", s.adminUpdatesCheckAPI)
	s.register("POST "+adminAPIRoot+"/updates/apply", s.adminUpdatesApplyAPI)
	s.register("POST "+adminAPIRoot+"/updates/dismiss", s.adminUpdatesDismissAPI)
	s.register("POST "+adminAPIRoot+"/restart", s.adminUpdatesRestartAPI)
	s.register("POST "+adminAPIRoot+"/backup", s.adminBackupCreateAPI)
	s.register("GET "+adminAPIRoot+"/backup/{id}", s.adminBackupDetailAPI)
	s.register("DELETE "+adminAPIRoot+"/backup/{id}", s.adminBackupDeleteAPI)
	s.register("GET "+adminAPIRoot+"/backup/{id}/download", s.adminBackupDownloadAPI)
	s.register("POST "+adminAPIRoot+"/backup/restore", s.adminBackupRestoreAPI)
	s.register("GET "+adminAPIRoot+"/backup/restore/status", s.adminBackupRestoreStatusAPI)
	s.register("POST "+adminAPIRoot+"/backup/test", s.adminBackupTestAPI)
	s.register("GET "+adminAPIRoot+"/backup/settings", s.adminBackupSettingsAPI)
	s.register("PATCH "+adminAPIRoot+"/backup/settings", s.adminBackupSettingsAPI)
	s.register("GET "+adminAPIRoot+"/scheduler/{id}", s.adminSchedulerDetailAPI)
	s.register("GET "+adminAPIRoot+"/scheduler/{id}/history", s.adminSchedulerHistoryAPI)
	s.register("POST "+adminAPIRoot+"/scheduler/{id}/run", s.adminSchedulerRunAPI)
	s.register("PATCH "+adminAPIRoot+"/scheduler/{id}", s.adminSchedulerSettingsAPI)
	s.register("GET "+adminAPIRoot+"/web/robots", s.adminWebRobotsAPI)
	s.register("GET "+adminAPIRoot+"/web", s.adminWebAPI)
	s.register("PATCH "+adminAPIRoot+"/web", s.adminWebAPI)
	s.register("PATCH "+adminAPIRoot+"/web/robots", s.adminWebRobotsAPI)
	s.register("GET "+adminAPIRoot+"/web/robots/preview", s.adminWebRobotsPreviewAPI)
	s.register("GET "+adminAPIRoot+"/web/well-known", s.adminWebWellKnownAPI)
	s.register("GET "+adminAPIRoot+"/web/well-known/preview/{name}", s.adminWebWellKnownPreviewAPI)
	s.register("POST "+adminAPIRoot+"/scheduler/{id}/enable", s.adminSchedulerEnableAPI)
	s.register("POST "+adminAPIRoot+"/scheduler/{id}/disable", s.adminSchedulerDisableAPI)
	s.register("GET "+adminAPIRoot+"/{username}/profile/token", s.adminProfileTokenAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/token", s.adminProfileTokenAPI)
	s.register("POST "+adminAPIRoot+"/{username}/profile/password", s.adminPasswordChangeAPI)
	s.register("POST "+adminRoot+"/setup", s.setup)
	s.register("POST "+adminRoot+"/setup/complete", s.completeSetup)
	s.register("GET /server/auth/invite/server/{token}", s.validateAdminInvitePage)
	s.register("POST /server/auth/invite/server/{token}", s.acceptAdminInvitePage)
	s.register("GET /api/v1/server/auth/invite/server/{token}", s.validateAdminInviteAPI)
	s.register("POST /api/v1/server/auth/invite/server/{token}", s.acceptAdminInviteAPI)
	s.register("GET /api/v1/server/"+s.adminPath+"/setup", s.setupStatusAPI)
	s.register("POST /api/v1/server/"+s.adminPath+"/setup/verify", s.verifySetupAPI)
}

func (s *Server) adminSchedulerRunNow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if s.options.Scheduler == nil {
		http.Error(w, "Scheduler is unavailable.", http.StatusServiceUnavailable)
		return
	}
	err := s.options.Scheduler.RunNow(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, scheduler.ErrUnknownTask):
		http.NotFound(w, r)
		return
	case errors.Is(err, scheduler.ErrTaskRunning):
		http.Error(w, "This task is already running.", http.StatusConflict)
		return
	case errors.Is(err, scheduler.ErrTaskDisabled):
		http.Error(w, "This task is disabled.", http.StatusConflict)
		return
	case err != nil:
		http.Error(w, "The task could not be started.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/scheduler", http.StatusSeeOther)
}

func (s *Server) setupTokenPath() string {
	return filepath.Join(s.configDir, "setup_token.txt")
}

func (s *Server) adminSecurityOverviewPageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	adminSection := strings.TrimPrefix(r.URL.Path, "/server/")
	adminSection = strings.TrimPrefix(adminSection, s.adminPath+"/")
	if s.handleAdminAuthProvider(w, r, admin, adminSection) {
		return
	}
	s.adminSecurityOverviewPage(w, r, admin)
}

func (s *Server) setupStatusAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil || !s.store.SetupTokenValid(s.setupTokenPath(), bearerToken(r)) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": map[string]string{"code": "SETUP_TOKEN_INVALID", "message": "Setup token is invalid."}})
		return
	}
	complete, err := s.store.SetupComplete(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "setup_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"complete": complete}})
}

func (s *Server) verifySetupAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil || !s.store.SetupTokenValid(s.setupTokenPath(), bearerToken(r)) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": map[string]string{"code": "SETUP_TOKEN_INVALID", "message": "Setup token is invalid."}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true}})
}

func (s *Server) adminRoot(w http.ResponseWriter, r *http.Request) {
	health := s.HealthSnapshot()
	if health.Status == "maintenance" && maintenanceDatabaseUnavailable(r.Context(), health.Maintenance, s.store) {
		s.maintenanceDashboard(w, r)
		return
	}
	complete, err := s.setupComplete(r)
	if err != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	if !complete {
		s.setupEntry(w, r)
		return
	}
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.adminDashboard(w, r, admin)
}

func (s *Server) adminSubpath(w http.ResponseWriter, r *http.Request) {
	complete, err := s.setupComplete(r)
	if err != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/server/"+s.adminPath+"/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(pathParts) >= 2 && (pathParts[1] == "notifications" || pathParts[1] == "preferences") {
		r.SetPathValue("admin_username", pathParts[0])
	}
	if len(pathParts) == 4 && pathParts[1] == "notifications" && pathParts[3] == "read" {
		r.SetPathValue("notification_id", pathParts[2])
	}
	if parts := strings.Split(strings.Trim(path, "/"), "/"); len(parts) == 2 && parts[0] != "" && parts[1] == "preferences" {
		if r.Method == http.MethodGet {
			s.adminPreferencesPage(w, r)
			return
		}
		if r.Method == http.MethodPost {
			s.saveAdminPreferencesPage(w, r)
			return
		}
	}
	if path == "setup" || path == "setup/" {
		if complete {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		s.setupEntry(w, r)
		return
	}
	if !complete {
		http.NotFound(w, r)
		return
	}
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if s.handleAdminAuthProvider(w, r, admin, path) {
		return
	}
	if path == "maintenance" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.adminMaintenancePage(w, r, admin)
		return
	}
	if path == "updates" {
		if r.Method == http.MethodPost {
			s.saveAdminUpdatesPage(w, r, admin)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.adminUpdatesPage(w, r, admin)
		return
	}
	if r.Method == http.MethodPost {
		switch path {
		case "updates/check":
			s.adminUpdatesCheckPage(w, r)
			return
		case "updates/apply":
			s.adminUpdatesApplyPage(w, r)
			return
		case "updates/dismiss":
			s.adminUpdatesDismissPage(w, r, admin)
			return
		case "restart":
			s.adminUpdatesRestartPage(w, r)
			return
		}
	}
	if path == "security/token/regenerate" && r.Method == http.MethodPost {
		s.regenerateOperatorTokenPage(w, r, admin)
		return
	}
	if path == "security/ratelimit" {
		s.adminRateLimitPage(w, r, admin)
		return
	}
	if path == "security/settings" {
		s.adminSecuritySettingsPage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/token" && r.Method == http.MethodPost {
		s.createProfileToken(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/token/existing" && r.Method == http.MethodPost {
		s.adoptProfileToken(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/password" {
		if r.Method == http.MethodPost {
			s.adminPasswordChangePage(w, r, admin)
			return
		}
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if path == admin.Username+"/profile" {
		if r.Method == http.MethodGet {
			s.adminProfilePage(w, r, admin, "", "")
			return
		}
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if path == admin.Username+"/profile/security" && r.Method == http.MethodGet {
		s.adminProfileSecurityPage(w, r, admin)
		return
	}
	if path == admin.Username+"/notifications" && r.Method == http.MethodGet {
		s.adminNotificationCenterPage(w, r, admin)
		return
	}
	if strings.HasPrefix(path, admin.Username+"/notifications/") {
		switch strings.TrimPrefix(path, admin.Username+"/notifications/") {
		case "read-all":
			s.adminNotificationHistoryActionPage(w, r, admin)
			return
		case "clear":
			s.adminNotificationClearPage(w, r, admin)
			return
		case "preferences":
			s.adminNotificationPreferencesPage(w, r, admin)
			return
		default:
			if strings.HasSuffix(path, "/read") {
				s.adminNotificationHistoryActionPage(w, r, admin)
				return
			}
		}
	}
	if path == admin.Username+"/profile/security/passkey/setup" && r.Method == http.MethodGet {
		s.adminPasskeySetupFormPage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/security/passkey/setup" && r.Method == http.MethodPost {
		s.adminPasskeySetupPage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/security/passkey/register" && r.Method == http.MethodPost {
		s.adminPasskeyRegisterPage(w, r, admin)
		return
	}
	if strings.HasPrefix(path, admin.Username+"/profile/security/passkey/") && r.Method == http.MethodPost {
		s.adminPasskeyManagementPage(w, r, admin, path)
		return
	}
	if path == admin.Username+"/profile/security/totp/setup" {
		if r.Method == http.MethodGet {
			s.adminTOTPSetupPage(w, r, admin)
			return
		}
		if r.Method == http.MethodPost {
			s.adminTOTPSetupSubmitPage(w, r, admin)
			return
		}
	}
	if path == admin.Username+"/profile/security/totp/verify" && r.Method == http.MethodPost {
		s.adminTOTPVerifyPage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/security/recovery-keys/ack" && r.Method == http.MethodPost {
		s.adminRecoveryAcknowledgePage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/security/totp/disable" && r.Method == http.MethodPost {
		s.adminTOTPDisablePage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/security/totp/recovery-keys" && r.Method == http.MethodPost {
		s.adminRecoveryKeysPage(w, r, admin)
		return
	}
	if path == admin.Username+"/profile/security/reauthenticate/passkey/challenge" && r.Method == http.MethodPost {
		s.adminReauthPasskeyChallengePage(w, r, admin)
		return
	}
	if path == "settings" {
		if r.Method == http.MethodPost {
			s.saveAdminServerSettings(w, r, admin)
			return
		}
		s.adminServerSettings(w, r, admin)
		return
	}
	if path == "privacy" {
		s.adminPrivacyPage(w, r, admin)
		return
	}
	if path == "security/policy" {
		s.adminDisclosurePolicyPage(w, r, admin)
		return
	}
	if path == "security/policy/reset" && r.Method == http.MethodPost {
		s.adminDisclosurePolicyResetPage(w, r, admin)
		return
	}
	if path == "email" {
		if r.Method == http.MethodPost {
			s.saveAdminEmailPage(w, r, admin)
			return
		}
		s.adminEmailPage(w, r, admin)
		return
	}
	if path == "notifications" {
		if r.Method == http.MethodPost {
			s.saveAdminNotificationsPage(w, r, admin)
			return
		}
		s.adminNotificationsPage(w, r, admin)
		return
	}
	if path == "admins" {
		s.adminInvitesPage(w, r, admin)
		return
	}
	if path == "ssl" {
		if r.Method == http.MethodPost {
			s.saveAdminSSLPage(w, r, admin)
			return
		}
		s.adminSSLPage(w, r, admin)
		return
	}
	if path == "network" {
		if r.Method == http.MethodPost {
			s.saveAdminNetworkPage(w, r, admin)
			return
		}
		s.adminNetworkPage(w, r, admin)
		return
	}
	if path == "network/geoip" {
		s.adminGeoIPPage(w, r, admin)
		return
	}
	if path == "network/blocklists" {
		if r.Method == http.MethodPost {
			s.adminBlocklistsSettingsPage(w, r)
		} else {
			s.adminBlocklistsPage(w, r, admin)
		}
		return
	}
	if path == "network/blocklists/sources" && r.Method == http.MethodPost {
		s.addBlocklistSourceForm(w, r)
		return
	}
	if strings.HasPrefix(path, "network/blocklists/sources/") && strings.HasSuffix(path, "/remove") && r.Method == http.MethodPost {
		id := strings.TrimSuffix(strings.TrimPrefix(path, "network/blocklists/sources/"), "/remove")
		s.removeBlocklistSourcePage(w, r, id)
		return
	}
	if path == "web/robots" {
		if r.Method == http.MethodPost {
			s.saveAdminWebRobotsPage(w, r, admin)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.adminWebRobotsPage(w, r, admin, "")
		return
	}
	if path == "security/tokens" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.adminTokensPage(w, r, admin, "", "")
		return
	}
	if strings.HasPrefix(path, "security/tokens/") && strings.HasSuffix(path, "/revoke") && r.Method == http.MethodPost {
		tokenID := strings.TrimSuffix(strings.TrimPrefix(path, "security/tokens/"), "/revoke")
		s.revokeAdminTokenPage(w, r, admin, tokenID)
		return
	}
	if strings.HasPrefix(path, "security/tokens/") && strings.HasSuffix(path, "/rotate") && r.Method == http.MethodPost {
		tokenID := strings.TrimSuffix(strings.TrimPrefix(path, "security/tokens/"), "/rotate")
		s.rotateAdminTokenPage(w, r, admin, tokenID)
		return
	}
	s.adminSection(w, r, admin, path)
}

func (s *Server) setupComplete(r *http.Request) (bool, error) {
	if s.store == nil {
		return false, fmt.Errorf("database is unavailable")
	}
	return s.store.SetupComplete(r.Context())
}

func (s *Server) setupEntry(w http.ResponseWriter, r *http.Request) {
	complete, err := s.setupComplete(r)
	if err != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	if complete {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodGet {
		s.writeSetupTokenForm(w, r, "")
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.writeSetupTokenForm(w, r, "The setup request is invalid.")
		return
	}
	token := r.FormValue("setup_token")
	if s.store == nil || !s.store.SetupTokenValid(s.setupTokenPath(), token) {
		w.WriteHeader(http.StatusUnauthorized)
		s.writeSetupTokenForm(w, r, "The setup token is invalid.")
		return
	}
	if r.FormValue("username") == "" && r.FormValue("password") == "" {
		s.writeAccountForm(w, r, token, "")
		return
	}
	if !validSetupCSRF(token, r.FormValue("csrf_token")) {
		w.WriteHeader(http.StatusForbidden)
		s.writeAccountForm(w, r, token, "The setup request could not be verified. Reload the form and try again.")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")
	if username == "" {
		username = "steward"
	}
	if !validAdminUsername(username) || strings.EqualFold(username, "administrator") {
		w.WriteHeader(http.StatusBadRequest)
		s.writeAccountForm(w, r, token, "Choose a valid username other than administrator.")
		return
	}
	if !validEmail(email) {
		w.WriteHeader(http.StatusBadRequest)
		s.writeAccountForm(w, r, token, "Enter a valid email address.")
		return
	}
	if len(password) < 8 || password != r.FormValue("password_confirm") {
		w.WriteHeader(http.StatusBadRequest)
		s.writeAccountForm(w, r, token, "Enter a matching password of at least 8 characters.")
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		http.Error(w, "Unable to create administrator credentials.", http.StatusInternalServerError)
		return
	}
	admin, err := s.store.PendingAdmin(r.Context(), username)
	if err == sql.ErrNoRows {
		admin, err = s.store.CreateAdmin(r.Context(), username, email, hash)
	}
	if err != nil {
		w.WriteHeader(http.StatusConflict)
		s.writeAccountForm(w, r, token, "The administrator account could not be created.")
		return
	}
	apiToken, err := s.store.CreateAdminToken(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Unable to create the administrator API token.", http.StatusInternalServerError)
		return
	}
	s.writeTokenAcknowledgement(w, r, token, admin, apiToken)
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	s.setupEntry(w, r)
}

func (s *Server) completeSetup(w http.ResponseWriter, r *http.Request) {
	complete, setupErr := s.setupComplete(r)
	if setupErr != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	if complete {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if s.store == nil || r.ParseForm() != nil {
		http.Error(w, "The setup request is invalid.", http.StatusBadRequest)
		return
	}
	token := r.FormValue("setup_token")
	if !s.store.SetupTokenValid(s.setupTokenPath(), token) {
		http.Error(w, "The setup token is invalid.", http.StatusUnauthorized)
		return
	}
	if !validSetupCSRF(token, r.FormValue("csrf_token")) {
		http.Error(w, "The setup request could not be verified.", http.StatusForbidden)
		return
	}
	if r.FormValue("token_acknowledged") != "yes" {
		s.writeAccountForm(w, r, token, "Save the API token before continuing. Submit the account form again to create a replacement token.")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	admin, err := s.store.PendingAdmin(r.Context(), r.FormValue("username"))
	if err != nil || strconv.FormatInt(admin.ID, 10) != r.FormValue("admin_id") {
		http.Error(w, "The setup account could not be verified.", http.StatusConflict)
		return
	}
	if err := s.store.ActivateAdmin(r.Context(), admin.ID); err != nil {
		http.Error(w, "The administrator account could not be activated.", http.StatusInternalServerError)
		return
	}
	if err := s.store.RevokeSetupToken(s.setupTokenPath()); err != nil {
		http.Error(w, "Setup completed, but the setup token could not be revoked.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	message := ""
	if r.URL.Query().Get("password_reset") == "1" {
		message = translateAdmin(r, "public.auth.password_reset.reset.completed")
	} else if r.URL.Query().Get("password_reset_requested") == "1" {
		message = translateAdmin(r, "public.auth.password_reset.forgot.generic")
	}
	s.renderLoginPage(w, r, http.StatusOK, message)
}

func (s *Server) renderLoginPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	csrf, err := issueCSRF(s.csrfSecretSnapshot(), w, r)
	if err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.initialize"), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_login_csrf", Value: "", Path: "/server/auth", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	content := PublicPage{Kind: "login", Title: translateAdmin(r, "public.login.title"), Description: translateAdmin(r, "public.login.description"), Lead: message, LoginCSRF: csrf, ExternalLogins: s.externalLoginOptions(r), ExternalAuthContinue: translateAdmin(r, "auth.external.continue")}
	s.renderPublicPageStatus(w, r, content, status)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.login.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.ParseForm() != nil {
		s.renderLoginPage(w, r, http.StatusUnauthorized, translateAdmin(r, "public.login.invalid_credentials"))
		return
	}
	cookie, err := r.Cookie("csrf_token")
	if !sameOriginRequest(r) {
		s.logCSRFFailure(r, "origin_validation_failed")
		slog.Warn("administrator login rejected", "reason", "csrf_validation_failed", "check", "origin")
		writePreferenceAPIError(w, http.StatusForbidden, "CSRF_FAILED", translateAdmin(r, "public.login.error.csrf"))
		return
	}
	if err != nil || !s.csrfTokenValid(cookie.Value, r.FormValue("csrf_token")) {
		s.logCSRFFailure(r, "token_validation_failed")
		slog.Warn("administrator login rejected", "reason", "csrf_validation_failed", "check", "token", "cookie_present", err == nil, "form_token_present", r.FormValue("csrf_token") != "", "token_valid", err == nil && s.csrfTokenValid(cookie.Value, r.FormValue("csrf_token")))
		writePreferenceAPIError(w, http.StatusForbidden, "CSRF_FAILED", translateAdmin(r, "public.login.error.csrf"))
		return
	}
	serverTokenValues, hasServerToken := r.Form["server_token"]
	usernameValues, hasUsername := r.Form["username"]
	passwordValues, hasPassword := r.Form["password"]
	if hasServerToken {
		if len(r.Form) != 2 || hasUsername || hasPassword || len(serverTokenValues) != 1 {
			slog.Warn("administrator login rejected", "reason", "ambiguous_fields")
			s.renderLoginPage(w, r, http.StatusUnauthorized, translateAdmin(r, "public.login.invalid_credentials"))
			return
		}
		allowed, retry := s.loginLimiter.allow(clientIP(r), "operator-token", time.Now())
		if !allowed {
			rejectLoginRateLimit(w, r, retry)
			return
		}
		if !s.operatorTokenMatches(serverTokenValues[0]) {
			slog.Warn("administrator login rejected", "reason", "operator_token")
			s.renderLoginPage(w, r, http.StatusUnauthorized, translateAdmin(r, "public.login.invalid_credentials"))
			return
		}
		admin, err := s.store.PrimaryAdmin(r.Context())
		if errors.Is(err, sql.ErrNoRows) {
			slog.Warn("administrator login rejected", "reason", "primary_admin_missing")
			s.renderLoginPage(w, r, http.StatusUnauthorized, translateAdmin(r, "public.login.invalid_credentials"))
			return
		}
		if err != nil {
			http.Error(w, translateAdmin(r, "public.login.error.verify"), http.StatusServiceUnavailable)
			return
		}
		s.continueAdminLogin(w, r, admin, "server_token")
		return
	}
	if !hasUsername || !hasPassword || len(usernameValues) != 1 || len(passwordValues) != 1 {
		slog.Warn("administrator login rejected", "reason", "ambiguous_fields")
		s.renderLoginPage(w, r, http.StatusUnauthorized, translateAdmin(r, "public.login.invalid_credentials"))
		return
	}
	username := strings.TrimSpace(usernameValues[0])
	allowed, retry := s.loginLimiter.allow(clientIP(r), username, time.Now())
	if !allowed {
		if _, _, failureErr := s.recordFailedAdminLogin(r, username); failureErr != nil {
			slog.Error("record rate-limited administrator login failure", "error", failureErr)
		}
		rejectLoginRateLimit(w, r, retry)
		return
	}
	admin, encoded, err := s.store.AuthenticateAdmin(r.Context(), username)
	valid := false
	if err == nil {
		valid, err = auth.VerifyPassword(encoded, r.FormValue("password"))
	} else if errors.Is(err, sql.ErrNoRows) {
		dummyPasswordHash.Do(func() {
			dummyPasswordHash.value, dummyPasswordHash.err = auth.HashPassword("invalid-account-timing-equalizer")
		})
		if dummyPasswordHash.err != nil {
			http.Error(w, translateAdmin(r, "public.login.error.verify"), http.StatusServiceUnavailable)
			return
		}
		_, _ = auth.VerifyPassword(dummyPasswordHash.value, r.FormValue("password"))
	}
	if err != nil || !valid {
		slog.Warn("administrator login rejected", "reason", "credentials")
		locked, retryAfter, lockErr := s.recordFailedAdminLogin(r, username)
		if lockErr != nil {
			http.Error(w, translateAdmin(r, "public.login.error.verify"), http.StatusServiceUnavailable)
			return
		}
		if locked {
			rejectLoginRateLimit(w, r, retryAfter)
			return
		}
		s.renderLoginPage(w, r, http.StatusUnauthorized, translateAdmin(r, "public.login.invalid_credentials"))
		return
	}
	if !IsAllowlisted(r.Context()) {
		locked, err := s.store.AdminLoginLocked(r.Context(), admin.ID)
		if err != nil {
			http.Error(w, translateAdmin(r, "public.login.error.verify"), http.StatusServiceUnavailable)
			return
		}
		if locked {
			rejectLoginRateLimit(w, r, loginWindow)
			return
		}
	}
	s.continueAdminLogin(w, r, admin, "password")
}

func (s *Server) recordFailedAdminLogin(r *http.Request, username string) (bool, time.Duration, error) {
	if IsAllowlisted(r.Context()) {
		return false, 0, nil
	}
	now := time.Now().UTC()
	settings := s.accountLockoutSettings()
	lockout := storage.AccountLockoutResult{}
	if s.store != nil && strings.TrimSpace(username) != "" {
		var err error
		lockout, err = s.store.RecordLoginFailureWithSettings(r.Context(), username, now, settings)
		if err != nil {
			return false, 0, err
		}
		if lockout.Event != "" {
			accountHash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
			details, _ := json.Marshal(map[string]any{
				"account_id": hex.EncodeToString(accountHash[:8]), "attempts": lockout.Attempts,
				"duration": lockout.Duration.String(), "locked_until": lockout.LockedUntil.Format(time.RFC3339),
			})
			if err := s.store.RecordSecurityEvent(r.Context(), lockout.Event, "system", clientIP(r), string(details)); err != nil {
				slog.Error("record account lockout event", "event", lockout.Event, "error", err)
			}
		}
	}
	address := clientAddress(r)
	bruteForce, credentialStuffing := false, false
	if address.IsValid() {
		bruteForce, credentialStuffing = s.loginLimiter.recordFailure(address.String(), username, now)
	}
	if s.store != nil && credentialStuffing {
		s.recordAuthenticationThreat(r, "credential_stuffing", "high", "rate_limit")
	}
	if s.store != nil && bruteForce {
		if s.securityBool("security.ip_block.enabled", true) && address.IsValid() {
			first := s.securityDuration("security.ip_block.first_duration", time.Hour)
			maximum := s.securityDuration("security.ip_block.max_duration", 7*24*time.Hour)
			block, err := s.store.RecordAutomaticIPBlock(r.Context(), address.String(), "brute_force", now, first, maximum, s.securityBool("security.ip_block.escalation", true))
			if err != nil {
				return false, 0, err
			}
			s.invalidateIPBlockCache()
			slog.Warn("administrator source IP automatically blocked", "ip", block.IP, "offense_count", block.OffenseCount, "expires_at", block.ExpiresAt)
			s.recordAuthenticationThreat(r, "brute_force", "medium", "ip_block")
		} else {
			s.recordAuthenticationThreat(r, "brute_force", "medium", "")
		}
	}
	var authLimited bool
	var authRetry time.Duration
	if s.options.RateLimiter != nil && address.IsValid() {
		identity, err := ratelimit.IPIdentity(address.String())
		if err != nil {
			return false, 0, err
		}
		decision, err := s.options.RateLimiter.Check(r.Context(), identity, ratelimit.AuthFailures, now)
		if err != nil {
			return false, 0, err
		}
		authLimited = !decision.Allowed
		authRetry = decision.RetryAfter
	}
	retry := time.Duration(0)
	if lockout.Locked {
		retry = time.Until(lockout.LockedUntil)
	}
	if retry < authRetry {
		retry = authRetry
	}
	return lockout.Locked || authLimited, retry, nil
}

func (s *Server) accountLockoutSettings() storage.AccountLockoutSettings {
	settings := storage.AccountLockoutSettings{
		SoftAttempts:      s.securityInt("security.account_lockout.soft_lock_attempts", 5),
		SoftWindow:        s.securityDuration("security.account_lockout.soft_lock_window", 15*time.Minute),
		SoftDuration:      s.securityDuration("security.account_lockout.soft_lock_duration", 15*time.Minute),
		HardAttempts:      s.securityInt("security.account_lockout.hard_lock_attempts", 10),
		HardWindow:        s.securityDuration("security.account_lockout.hard_lock_window", time.Hour),
		HardDuration:      s.securityDuration("security.account_lockout.hard_lock_duration", time.Hour),
		PermanentAttempts: s.securityInt("security.account_lockout.permanent_lock_attempts", 15),
		PermanentWindow:   s.securityDuration("security.account_lockout.permanent_lock_window", 24*time.Hour),
	}
	if settings.HardAttempts <= settings.SoftAttempts || settings.PermanentAttempts <= settings.HardAttempts {
		return storage.AccountLockoutSettings{
			SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
			HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
			PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
		}
	}
	return settings
}

func (s *Server) securityBool(key string, fallback bool) bool {
	s.settingsMu.RLock()
	value, ok := s.options.ServerSettings[key].(bool)
	s.settingsMu.RUnlock()
	if !ok {
		return fallback
	}
	return value
}

func (s *Server) securityInt(key string, fallback int) int {
	s.settingsMu.RLock()
	value := s.options.ServerSettings[key]
	s.settingsMu.RUnlock()
	switch number := value.(type) {
	case int:
		return number
	case int64:
		return int(number)
	case float64:
		if number == float64(int(number)) {
			return int(number)
		}
	}
	return fallback
}

func (s *Server) securityDuration(key string, fallback time.Duration) time.Duration {
	s.settingsMu.RLock()
	value, _ := s.options.ServerSettings[key].(string)
	s.settingsMu.RUnlock()
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err == nil && days > 0 && days <= 365 {
			return time.Duration(days) * 24 * time.Hour
		}
		return fallback
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

func (s *Server) recordAuthenticationThreat(r *http.Request, kind, severity, action string) {
	details, _ := json.Marshal(map[string]string{"detection_type": kind, "severity": severity, "source_ip": clientIP(r), "action": action})
	if err := s.store.RecordSecurityEvent(r.Context(), "security.breach_detected", "system", clientIP(r), string(details)); err != nil {
		slog.Error("record authentication threat", "detection_type", kind, "error", err)
	}
	if action != "" {
		actionDetails, _ := json.Marshal(map[string]string{"detection_type": kind, "action": action, "source_ip": clientIP(r)})
		if err := s.store.RecordSecurityEvent(r.Context(), "security.breach_auto_action", "system", clientIP(r), string(actionDetails)); err != nil {
			slog.Error("record authentication auto-action", "detection_type", kind, "error", err)
		}
	}
	s.notifySecurityThreat(r.Context(), kind, severity, clientIP(r), action)
	slog.Warn("authentication threat detected", "detection_type", kind, "severity", severity, "source_ip", clientIP(r), "action", action)
}

func (s *Server) notifySecurityThreat(ctx context.Context, kind, severity, sourceIP, action string) {
	if !s.emailAvailable() || s.options.SendContactEmail == nil || s.adminNotificationSettings()["notify.email.events_security_alert"] != true {
		return
	}
	recipient := s.contactRoleEmail("admin")
	if recipient == "" {
		recipient = s.contactRoleEmail("security")
	}
	if recipient == "" {
		slog.Warn("security alert email skipped", "reason", "no administrator contact configured", "detection_type", kind)
		return
	}
	body := fmt.Sprintf("A %s security event was detected.\nSeverity: %s\nSource IP: %s\nAutomated action: %s\n", kind, severity, sourceIP, action)
	if err := s.options.SendContactEmail(ctx, recipient, "", "Security alert - Casanon", body); err != nil {
		slog.Error("send security alert email", "detection_type", kind, "error", err)
	}
}

func (s *Server) createAdminSession(w http.ResponseWriter, r *http.Request, admin storage.Admin, method string, mfaUsed bool) {
	session, err := randomHex(32)
	if err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	if !s.csrfSecretReady() {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	if err := s.store.UpdateLastLogin(r.Context(), admin.ID); err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	if err := s.store.CreateSessionWithMethod(r.Context(), admin, session, clientIP(r), r.UserAgent(), method); err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	s.recordAdminLoginNotification(r, admin, method, boolPointer(mfaUsed))
	if err := setCSRFToken(s.csrfSecretSnapshot(), w, r); err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_admin_session", Value: session, Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 30 * 24 * 60 * 60})
	http.SetCookie(w, &http.Cookie{Name: "casanon_admin_csrf", Value: "", Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: "casanon_login_csrf", Value: "", Path: "/server/auth", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/server/"+s.adminPath, http.StatusSeeOther)
}

func rejectLoginRateLimit(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(wait)))
	http.Error(w, translateAdmin(r, "public.login.error.rate_limited"), http.StatusTooManyRequests)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusServiceUnavailable)
		return
	}
	cookie, err := r.Cookie("casanon_admin_session")
	if err != nil || !s.validAdminCSRF(r) {
		writePreferenceAPIError(w, http.StatusForbidden, "CSRF_FAILED", translateAdmin(r, "public.login.error.csrf"))
		return
	}
	admin, adminErr := s.store.AdminForSession(r.Context(), cookie.Value)
	sessionIdentity, identityErr := s.store.AdminSessionIdentity(r.Context(), cookie.Value)
	if adminErr != nil || identityErr != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusUnauthorized)
		return
	}
	if err := s.store.DeleteSession(r.Context(), cookie.Value); err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	sessionDuration := time.Now().UTC().Unix() - sessionIdentity.CreatedAt
	if sessionDuration < 0 {
		sessionDuration = 0
	}
	logoutDetails, _ := json.Marshal(map[string]any{"admin_username": admin.Username, "session_duration_seconds": sessionDuration})
	if err := s.store.RecordSecurityEvent(r.Context(), "admin.logout", fmt.Sprint(admin.ID), clientIP(r), string(logoutDetails)); err != nil {
		slog.Error("record administrator logout audit event", "admin_id", admin.ID, "error", err)
	}
	s.notifyOtherAdmins(r.Context(), admin, "admin.logout", "Administrator signed out", admin.Username+" signed out.")
	for _, name := range []string{"casanon_admin_session", "casanon_admin_csrf", "casanon_login_csrf"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	}
	if err := setCSRFToken(s.csrfSecretSnapshot(), w, r); err != nil {
		http.Error(w, translateAdmin(r, "public.login.error.session"), http.StatusInternalServerError)
		return
	}
	if s.oidcLogoutRedirect(w, r, admin, sessionIdentity) {
		return
	}
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func (s *Server) adminForRequest(w http.ResponseWriter, r *http.Request) (storage.Admin, bool) {
	if s.store == nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return storage.Admin{}, false
	}
	cookie, err := r.Cookie("casanon_admin_session")
	if err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return storage.Admin{}, false
	}
	admin, err := s.store.AdminForSession(r.Context(), cookie.Value)
	if err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return storage.Admin{}, false
	}
	if !s.refreshAdminOIDCSession(r, admin, cookie.Value) {
		http.SetCookie(w, &http.Cookie{Name: "casanon_admin_session", Value: "", Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return storage.Admin{}, false
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		if !s.validAdminCSRF(r) {
			writePreferenceAPIError(w, http.StatusForbidden, "CSRF_FAILED", translateAdmin(r, "public.login.error.csrf"))
			return storage.Admin{}, false
		}
	case http.MethodGet:
		if !s.csrfSecretReady() {
			http.Error(w, translateAdmin(r, "public.login.error.initialize"), http.StatusServiceUnavailable)
			return storage.Admin{}, false
		}
		if _, err := issueCSRF(s.csrfSecretSnapshot(), w, r); err != nil {
			http.Error(w, "Page security could not be initialized.", http.StatusInternalServerError)
			return storage.Admin{}, false
		}
		_ = s.store.TouchSession(r.Context(), cookie.Value)
	}
	return admin, true
}

func (s *Server) adminDashboard(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	csrfToken := adminCSRFValue(r)
	status := "unhealthy"
	if s.store != nil && s.store.Ping(r.Context()) == nil {
		status = "degraded"
	}
	body := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Dashboard</h1><p class="page-lead">Signed in as %s.</p></header><section class="section-card" aria-labelledby="dashboard-status-title"><h2 id="dashboard-status-title">Status</h2><p class="status-banner status-%s">%s</p><p>The health endpoint includes component checks and degraded reasons.</p><a href="/server/healthz">View health status</a></section><section class="section-card" aria-labelledby="dashboard-runtime-title"><h2 id="dashboard-runtime-title">Runtime</h2><dl><dt>Uptime</dt><dd>%s</dd><dt>Version</dt><dd>%s</dd><dt>Requests</dt><dd>%s</dd><dt>Active connections</dt><dd>%d</dd></dl></section><section class="section-card" aria-labelledby="dashboard-actions-title"><h2 id="dashboard-actions-title">Server</h2><ul><li><a href="/server/%s/settings">Settings</a></li><li><a href="/server/%s/network/tor">Tor network</a></li><li><a href="/server/%s/backup">Backups</a></li><li><a href="/server/%s/security/auth">Authentication</a></li></ul></section>`, html.EscapeString(admin.Username), healthStatusClass(status), html.EscapeString(healthStatusLabel(status)), humanDuration(time.Since(s.options.StartTime)), html.EscapeString(s.options.Version), formatCount(s.requestsTotal.Load()), s.active.Load(), s.adminPath, s.adminPath, s.adminPath, s.adminPath)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Dashboard", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrfToken, ActiveNav: "dashboard", Status: status, Content: template.HTML(body)})
}

func (s *Server) adminSection(w http.ResponseWriter, r *http.Request, admin storage.Admin, section string) {
	allowed := map[string]string{
		"settings": "Server settings", "ssl": "SSL/TLS", "email": "Email", "scheduler": "Scheduler", "logs": "Logs", "logs/audit": "Audit logs", "backup": "Backup and restore", "updates": "Updates", "info": "Server information", "metrics": "Metrics", "network": "Network settings", "network/tor": "Tor configuration", "network/i2p": "I2P configuration", "network/geoip": "GeoIP settings", "security": "Security settings", "security/auth": "Authentication settings", "security/tokens": "API tokens", "security/firewall": "Firewall", "admins": "Server administrators", "notifications": "Notifications", "web": "Web settings", "web/robots": "robots.txt", "web/well-known": "Well-known entries",
	}
	title, exists := allowed[section]
	if !exists {
		http.NotFound(w, r)
		return
	}
	if section == "info" {
		s.adminServerInfo(w, r, admin)
		return
	}
	if section == "scheduler" {
		s.adminScheduler(w, r, admin)
		return
	}
	if section == "backup" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.adminBackupPage(w, r, admin)
		return
	}
	if section == "settings" {
		s.adminServerSettings(w, r, admin)
		return
	}
	if section == "ssl" {
		s.adminSSLPage(w, r, admin)
		return
	}
	if section == "metrics" {
		if r.Method == http.MethodPost {
			s.saveAdminMetrics(w, r, admin)
			return
		}
		s.adminMetrics(w, r, admin, "")
		return
	}
	if section == "web" {
		if r.Method == http.MethodPost {
			s.saveAdminWebCORS(w, r, admin)
			return
		}
		s.adminWebPage(w, r, admin)
		return
	}
	if section == "web/well-known" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.adminWebWellKnownPage(w, r, admin)
		return
	}
	if section == "web/robots" {
		s.adminWebRobotsPage(w, r, admin, "")
		return
	}
	if section == "logs" {
		s.adminLogsPage(w, r, admin, "")
		return
	}
	if section == "logs/audit" {
		s.adminLogsPage(w, r, admin, "audit")
		return
	}
	if section == "network/tor" {
		s.adminTorPage(w, r, admin)
		return
	}
	if section == "network/i2p" {
		s.adminI2PPage(w, r, admin)
		return
	}
	if section == "network/geoip" {
		s.adminGeoIPPage(w, r, admin)
		return
	}
	if section == "network/blocklists" {
		s.adminBlocklistsPage(w, r, admin)
		return
	}
	if section == "network" {
		s.adminNetworkPage(w, r, admin)
		return
	}
	if section == "security/firewall" {
		s.adminFirewallPage(w, r, admin)
		return
	}
	if section == "security" {
		s.adminSecurityPage(w, r, admin, "", "")
		return
	}
	csrfToken := adminCSRFValue(r)
	activeNav := strings.NewReplacer("/", "-", "_", "-").Replace(section)
	body := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">Signed in as %s.</p></header><section class="section-card"><p>This administration workflow is not available in this server build.</p><a href="/server/%s">Return to server overview</a></section>`, html.EscapeString(title), html.EscapeString(admin.Username), s.adminPath)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: title, Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrfToken, ActiveNav: activeNav, Status: "Status unavailable", Content: template.HTML(body)})
}

func (s *Server) adminServerInfo(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	csrfToken := adminCSRFValue(r)
	started := s.options.StartTime.UTC().Format(time.RFC3339)
	startedDisplay := started
	if s.store != nil && admin.ID != 0 && !s.options.StartTime.IsZero() {
		preferences, err := s.store.AdminPreferences(r.Context(), admin.ID)
		if err != nil {
			http.Error(w, "Administrator preferences are unavailable.", http.StatusServiceUnavailable)
			return
		}
		startedDisplay = formatAdminDateTime(s.options.StartTime, preferences, requestDateTimeZone(r, adminTimeZone()))
	}
	if s.options.StartTime.IsZero() {
		started = "Unavailable"
		startedDisplay = started
	}
	commit := s.options.Commit
	if commit == "" {
		commit = "Unavailable"
	}
	buildDate := s.options.BuildDate
	if buildDate == "" {
		buildDate = "Unavailable"
	}
	address := s.options.Address
	if address == "" {
		address = "Unavailable"
	}
	body := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Server information</h1><p class="page-lead">Build and runtime details for this Casanon instance.</p></header><section class="section-card" aria-labelledby="server-build-title"><h2 id="server-build-title">Build</h2><dl><dt>Version</dt><dd>%s</dd><dt>Commit</dt><dd>%s</dd><dt>Build date</dt><dd>%s</dd></dl></section><section class="section-card" aria-labelledby="server-runtime-title"><h2 id="server-runtime-title">Runtime</h2><dl><dt>Operating system</dt><dd>%s</dd><dt>Architecture</dt><dd>%s</dd><dt>Go runtime</dt><dd>%s</dd><dt>Mode</dt><dd>%s</dd><dt>Listen address</dt><dd>%s</dd><dt>Started</dt><dd><time datetime="%s">%s</time></dd><dt>Uptime</dt><dd>%s</dd></dl></section>`, html.EscapeString(s.options.Version), html.EscapeString(commit), html.EscapeString(buildDate), runtime.GOOS, runtime.GOARCH, html.EscapeString(runtime.Version()), html.EscapeString(s.serverMode()), html.EscapeString(address), html.EscapeString(started), html.EscapeString(startedDisplay), humanDuration(time.Since(s.options.StartTime)))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Server information", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrfToken, ActiveNav: "info", Status: "Status unavailable", Content: template.HTML(body)})
}

func (s *Server) writeSetupTokenForm(w http.ResponseWriter, r *http.Request, message string) {
	form := fmt.Sprintf(`<form class="stack" method="post" action="/server/%s/setup"><label for="setup-token">Setup token</label><input class="input" id="setup-token" name="setup_token" autocomplete="off" required><button class="btn btn-primary" type="submit">Continue</button></form>`, s.adminPath)
	s.renderSetupPage(w, r, "Initial setup", "Enter the one-time setup token shown by the server.", "Verify setup token", message, form)
}

func (s *Server) writeAccountForm(w http.ResponseWriter, r *http.Request, setupToken, message string) {
	form := fmt.Sprintf(`<form class="stack" method="post" action="/server/%s/setup"><input type="hidden" name="setup_token" value="%s"><input type="hidden" name="csrf_token" value="%s"><label for="setup-username">Username</label><input class="input" id="setup-username" name="username" value="steward" autocomplete="username" required><label for="setup-email">Email</label><input class="input" id="setup-email" type="email" name="email" autocomplete="email" required><label for="setup-password">Password</label><input class="input" id="setup-password" type="password" name="password" autocomplete="new-password" minlength="8" required><label for="setup-password-confirm">Confirm password</label><input class="input" id="setup-password-confirm" type="password" name="password_confirm" autocomplete="new-password" minlength="8" required><button class="btn btn-primary" type="submit">Create administrator</button></form>`, s.adminPath, html.EscapeString(setupToken), setupCSRF(setupToken))
	s.renderSetupPage(w, r, "Create primary administrator", "Create the first administrator account for this server.", "Administrator account", message, form)
}

func (s *Server) writeTokenAcknowledgement(w http.ResponseWriter, r *http.Request, setupToken string, admin storage.Admin, token string) {
	if token == "" {
		form := fmt.Sprintf(`<form class="stack" method="post" action="/server/%s/setup/complete"><input type="hidden" name="setup_token" value="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="admin_id" value="%d"><input type="hidden" name="username" value="%s"><button class="btn btn-primary" type="submit">Continue</button></form>`, s.adminPath, html.EscapeString(setupToken), setupCSRF(setupToken), admin.ID, html.EscapeString(admin.Username))
		s.renderSetupPage(w, r, "Save API token", "Save the API token before setup can finish.", "API token", "", form)
		return
	}
	form := fmt.Sprintf(`<output class="api-token" aria-label="API token"><code>%s</code></output><form class="stack" method="post" action="/server/%s/setup/complete"><input type="hidden" name="setup_token" value="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="admin_id" value="%d"><input type="hidden" name="username" value="%s"><label class="consent-option"><input type="checkbox" name="token_acknowledged" value="yes" required>I saved the token</label><button class="btn btn-primary" type="submit">Finish setup</button></form>`, html.EscapeString(token), s.adminPath, html.EscapeString(setupToken), setupCSRF(setupToken), admin.ID, html.EscapeString(admin.Username))
	s.renderSetupPage(w, r, "Save API token", "This token is shown once. Store it in a secure password manager.", "API token", "", form)
}

func (s *Server) renderSetupPage(w http.ResponseWriter, r *http.Request, title, lead, sectionTitle, message, form string) {
	content := fmt.Sprintf(`<div class="container container-sm"><header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header><section class="section-card" aria-labelledby="setup-section-title"><h2 id="setup-section-title">%s</h2>%s%s</section></div>`, html.EscapeString(title), html.EscapeString(lead), html.EscapeString(sectionTitle), setupMessage(message), form)
	_, toastDuration, toastWarningDuration := s.runtimeCSSValues()
	RenderAdminPage(w, r, AdminPageData{Title: title, Version: s.options.Version, AssetStamp: buildAssetStamp(s.options.Version, s.options.Commit), RuntimeAssetStamp: s.runtimeCSSAssetStamp(), ToastDuration: toastDuration, ToastWarningDuration: toastWarningDuration, ToastPosition: s.toastPosition(), AdminPath: s.adminPath, Status: "Setup pending", Setup: true, Content: template.HTML(content)})
}

func setupMessage(message string) string {
	if message == "" {
		return ""
	}
	return `<p class="notice" role="alert">` + html.EscapeString(message) + `</p>`
}

func setupCSRF(token string) string {
	hash := sha256.Sum256([]byte("casanon-setup-csrf:" + token))
	return hex.EncodeToString(hash[:])
}

func validSetupCSRF(token, submitted string) bool {
	expected, err := hex.DecodeString(setupCSRF(token))
	actual, decodeErr := hex.DecodeString(submitted)
	return err == nil && decodeErr == nil && hmac.Equal(expected, actual)
}

func validEmail(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && strings.Contains(address.Address, "@")
}

func randomHex(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func constantStringEqual(left, right string) bool {
	return hmac.Equal([]byte(left), []byte(right))
}

func bearerToken(r *http.Request) string {
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(value, "Bearer ")
}

func clientIP(r *http.Request) string {
	if strings.HasPrefix(r.RemoteAddr, "tor:") {
		return r.RemoteAddr
	}
	address := clientAddress(r)
	if !address.IsValid() {
		return "unknown"
	}
	return address.String()
}
