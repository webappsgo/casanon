package auth

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var providerNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

type ProviderFamily struct {
	Enabled   bool               `yaml:"enabled" json:"enabled"`
	Providers []ExternalProvider `yaml:"providers" json:"providers"`
}

type ExternalProvider struct {
	Name           string              `yaml:"name" json:"name"`
	DisplayName    string              `yaml:"display_name" json:"display_name"`
	Enabled        bool                `yaml:"enabled" json:"enabled"`
	AutoRegister   bool                `yaml:"auto_register" json:"auto_register"`
	AdminGroups    []string            `yaml:"admin_groups" json:"admin_groups"`
	RoleMapping    map[string][]string `yaml:"role_mapping" json:"role_mapping"`
	ClaimsMapping  map[string]string   `yaml:"claims_mapping,omitempty" json:"claims_mapping,omitempty"`
	UsernamePolicy UsernamePolicy      `yaml:"username_resolution" json:"username_resolution"`
	OIDC           OIDCSettings        `yaml:"oidc,omitempty" json:"oidc,omitempty"`
	LDAP           LDAPSettings        `yaml:"ldap,omitempty" json:"ldap,omitempty"`
	SAML           SAMLSettings        `yaml:"saml,omitempty" json:"saml,omitempty"`
}

type UsernamePolicy struct {
	Mode        string `yaml:"mode" json:"mode"`
	AllowCustom bool   `yaml:"allow_custom_on_first_login" json:"allow_custom_on_first_login"`
}

type OIDCSettings struct {
	Issuer                 string            `yaml:"issuer" json:"issuer"`
	ClientID               string            `yaml:"client_id" json:"client_id"`
	ClientSecret           string            `yaml:"-" json:"-"`
	Scopes                 []string          `yaml:"scopes" json:"scopes"`
	Claims                 map[string]string `yaml:"claims_mapping" json:"claims_mapping"`
	GroupsClaim            string            `yaml:"groups_claim" json:"groups_claim"`
	PKCE                   bool              `yaml:"pkce" json:"pkce"`
	ClockSkew              time.Duration     `yaml:"clock_skew" json:"clock_skew"`
	DiscoveryCacheTTL      time.Duration     `yaml:"discovery_cache_ttl" json:"discovery_cache_ttl"`
	TokenRefreshInterval   time.Duration     `yaml:"token_refresh_interval" json:"token_refresh_interval"`
	RPInitiatedLogout      bool              `yaml:"rp_initiated_logout" json:"rp_initiated_logout"`
	BackchannelLogout      bool              `yaml:"backchannel_logout" json:"backchannel_logout"`
	RevokeSessionsOnDelete bool              `yaml:"revoke_sessions_on_delete" json:"revoke_sessions_on_delete"`
}

type LDAPSettings struct {
	Server             string            `yaml:"server" json:"server"`
	BindDN             string            `yaml:"bind_dn" json:"bind_dn"`
	BindPassword       string            `yaml:"-" json:"-"`
	BaseDN             string            `yaml:"base_dn" json:"base_dn"`
	UserFilter         string            `yaml:"user_filter" json:"user_filter"`
	Attributes         map[string]string `yaml:"attributes" json:"attributes"`
	TLSMode            string            `yaml:"tls_mode" json:"tls_mode"`
	TLSVerify          bool              `yaml:"tls_verify" json:"tls_verify"`
	ConnectTimeout     time.Duration     `yaml:"connect_timeout" json:"connect_timeout"`
	RequestTimeout     time.Duration     `yaml:"request_timeout" json:"request_timeout"`
	FailoverServers    []string          `yaml:"failover_servers" json:"failover_servers"`
	FollowReferrals    bool              `yaml:"follow_referrals" json:"follow_referrals"`
	PageSize           uint32            `yaml:"page_size" json:"page_size"`
	NestedGroups       bool              `yaml:"nested_groups" json:"nested_groups"`
	BindFailureBackoff time.Duration     `yaml:"bind_failure_backoff" json:"bind_failure_backoff"`
}

type SAMLSettings struct {
	IDPMetadataURL    string            `yaml:"idp_metadata_url" json:"idp_metadata_url"`
	IDPMetadataXML    string            `yaml:"idp_metadata_xml,omitempty" json:"idp_metadata_xml,omitempty"`
	SPEntityID        string            `yaml:"sp_entity_id" json:"sp_entity_id"`
	ACSURL            string            `yaml:"acs_url" json:"acs_url"`
	SignRequests      bool              `yaml:"sign_requests" json:"sign_requests"`
	ClockSkew         time.Duration     `yaml:"clock_skew" json:"clock_skew"`
	AttributeMapping  map[string]string `yaml:"attribute_mapping" json:"attribute_mapping"`
	NameIDFormat      string            `yaml:"nameid_format" json:"nameid_format"`
	AutoGenerateCert  bool              `yaml:"auto_generate_cert" json:"auto_generate_cert"`
	CertExpiryDays    int               `yaml:"cert_expiry_days" json:"cert_expiry_days"`
	SPCertPath        string            `yaml:"sp_cert_path" json:"sp_cert_path"`
	SPKeyPath         string            `yaml:"sp_key_path" json:"sp_key_path"`
	SPCertificatePEM  string            `yaml:"sp_certificate_pem,omitempty" json:"sp_certificate_pem,omitempty"`
	SPPrivateKeyPEM   string            `yaml:"-" json:"-"`
	SLOEnabled        bool              `yaml:"slo_enabled" json:"slo_enabled"`
	IDPSLOURL         string            `yaml:"idp_slo_url" json:"idp_slo_url"`
	AllowIDPInitiated bool              `yaml:"allow_idp_initiated" json:"allow_idp_initiated"`
}

func ValidateProvider(family string, provider ExternalProvider) error {
	if family != "oidc" && family != "ldap" && family != "saml" {
		return errors.New("provider family must be oidc, ldap, or saml")
	}
	if !providerNamePattern.MatchString(provider.Name) {
		return errors.New("provider name must start with a lowercase letter and contain only lowercase letters, numbers, hyphens, or underscores")
	}
	if strings.TrimSpace(provider.DisplayName) == "" {
		return errors.New("provider display name is required")
	}
	if provider.UsernamePolicy.Mode != "" && provider.UsernamePolicy.Mode != "prompt_on_first_login" && provider.UsernamePolicy.Mode != "reject_if_conflict" {
		return errors.New("username resolution mode must be prompt_on_first_login or reject_if_conflict")
	}
	for role, groups := range provider.RoleMapping {
		if role != "admin" && role != "moderator" && role != "user" {
			return fmt.Errorf("unsupported external role mapping %q", role)
		}
		for _, group := range groups {
			if strings.TrimSpace(group) == "" {
				return errors.New("role mapping groups cannot be empty")
			}
		}
	}
	switch family {
	case "oidc":
		if err := absoluteHTTPSURL(provider.OIDC.Issuer); err != nil {
			return fmt.Errorf("OIDC issuer: %w", err)
		}
		if strings.TrimSpace(provider.OIDC.ClientID) == "" {
			return errors.New("OIDC client ID is required")
		}
	case "ldap":
		parsed, err := url.Parse(provider.LDAP.Server)
		if err != nil || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") || parsed.Host == "" {
			return errors.New("LDAP server must be an ldap:// or ldaps:// URL")
		}
		if strings.TrimSpace(provider.LDAP.BaseDN) == "" || strings.TrimSpace(provider.LDAP.UserFilter) == "" {
			return errors.New("LDAP base DN and user filter are required")
		}
		if provider.LDAP.TLSMode != "" && provider.LDAP.TLSMode != "ldaps" && provider.LDAP.TLSMode != "starttls" && provider.LDAP.TLSMode != "none" {
			return errors.New("LDAP TLS mode must be ldaps, starttls, or none")
		}
	case "saml":
		if provider.SAML.IDPMetadataURL == "" && provider.SAML.IDPMetadataXML == "" {
			return errors.New("SAML IdP metadata URL or XML is required")
		}
		if provider.SAML.IDPMetadataURL != "" {
			if err := absoluteHTTPSURL(provider.SAML.IDPMetadataURL); err != nil {
				return fmt.Errorf("SAML metadata URL: %w", err)
			}
		}
		if provider.SAML.SPEntityID != "" {
			if err := absoluteHTTPSURL(provider.SAML.SPEntityID); err != nil {
				return fmt.Errorf("SAML SP entity ID: %w", err)
			}
		}
		if provider.SAML.ACSURL != "" {
			if err := absoluteHTTPSURL(provider.SAML.ACSURL); err != nil {
				return fmt.Errorf("SAML ACS URL: %w", err)
			}
		}
		if provider.SAML.AutoGenerateCert && (provider.SAML.SPCertPath != "" || provider.SAML.SPKeyPath != "") {
			return errors.New("SAML certificate paths cannot be set when automatic certificate generation is enabled")
		}
		if !provider.SAML.AutoGenerateCert && ((provider.SAML.SPCertPath == "") != (provider.SAML.SPKeyPath == "")) {
			return errors.New("SAML certificate and private key paths must be provided together")
		}
	}
	return nil
}

func absoluteHTTPSURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("must be an absolute HTTPS URL without user information or a fragment")
	}
	return nil
}
