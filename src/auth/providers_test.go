package auth

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExternalProviderJSONNeverReturnsCredentials(t *testing.T) {
	provider := ExternalProvider{
		Name: "work",
		OIDC: OIDCSettings{ClientSecret: "oidc-secret"},
		LDAP: LDAPSettings{BindPassword: "directory-secret"},
		SAML: SAMLSettings{SPPrivateKeyPEM: "private-key"},
	}
	encoded, err := json.Marshal(provider)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, secret := range []string{"oidc-secret", "directory-secret", "private-key"} {
		if strings.Contains(text, secret) {
			t.Fatalf("provider JSON exposed a credential: %s", secret)
		}
	}
}

func TestValidateProviderRejectsUnsupportedFamily(t *testing.T) {
	if err := ValidateProvider("radius", ExternalProvider{Name: "directory", DisplayName: "Directory"}); err == nil {
		t.Fatal("expected unsupported provider family to fail validation")
	}
}

func TestValidateProviderEnforcesFamilySettings(t *testing.T) {
	validLDAP := ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "ldaps://directory.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})"}}
	validOIDC := ExternalProvider{Name: "work", DisplayName: "Work", OIDC: OIDCSettings{Issuer: "https://id.example.test", ClientID: "casanon"}}
	validSAML := ExternalProvider{Name: "staff", DisplayName: "Staff", SAML: SAMLSettings{IDPMetadataXML: "<metadata/>"}}
	for _, test := range []struct {
		name     string
		family   string
		provider ExternalProvider
		wantErr  bool
	}{
		{name: "valid OIDC", family: "oidc", provider: validOIDC},
		{name: "OIDC requires HTTPS issuer", family: "oidc", provider: ExternalProvider{Name: "work", DisplayName: "Work", OIDC: OIDCSettings{Issuer: "http://id.example.test", ClientID: "casanon"}}, wantErr: true},
		{name: "OIDC requires client ID", family: "oidc", provider: ExternalProvider{Name: "work", DisplayName: "Work", OIDC: OIDCSettings{Issuer: "https://id.example.test"}}, wantErr: true},
		{name: "valid LDAP", family: "ldap", provider: validLDAP},
		{name: "LDAP requires server scheme", family: "ldap", provider: ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "https://directory.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})"}}, wantErr: true},
		{name: "LDAP requires search settings", family: "ldap", provider: ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "ldap://directory.example.test"}}, wantErr: true},
		{name: "LDAP TLS mode is constrained", family: "ldap", provider: ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "ldap://directory.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "automatic"}}, wantErr: true},
		{name: "valid SAML", family: "saml", provider: validSAML},
		{name: "SAML requires metadata", family: "saml", provider: ExternalProvider{Name: "staff", DisplayName: "Staff"}, wantErr: true},
		{name: "SAML URLs reject HTTP", family: "saml", provider: ExternalProvider{Name: "staff", DisplayName: "Staff", SAML: SAMLSettings{IDPMetadataURL: "http://id.example.test/metadata"}}, wantErr: true},
		{name: "SAML certificate paths are paired", family: "saml", provider: ExternalProvider{Name: "staff", DisplayName: "Staff", SAML: SAMLSettings{IDPMetadataXML: "<metadata/>", SPCertPath: "/cert.pem"}}, wantErr: true},
		{name: "SAML automatic certificate owns its paths", family: "saml", provider: ExternalProvider{Name: "staff", DisplayName: "Staff", SAML: SAMLSettings{IDPMetadataXML: "<metadata/>", AutoGenerateCert: true, SPCertPath: "/cert.pem", SPKeyPath: "/key.pem"}}, wantErr: true},
		{name: "provider names are constrained", family: "ldap", provider: ExternalProvider{Name: "Bad Name", DisplayName: "Directory"}, wantErr: true},
		{name: "display name is required", family: "ldap", provider: ExternalProvider{Name: "directory"}, wantErr: true},
		{name: "role names are constrained", family: "ldap", provider: ExternalProvider{Name: "directory", DisplayName: "Directory", RoleMapping: map[string][]string{"owner": {"staff"}}}, wantErr: true},
		{name: "role groups cannot be blank", family: "ldap", provider: ExternalProvider{Name: "directory", DisplayName: "Directory", RoleMapping: map[string][]string{"admin": {" "}}}, wantErr: true},
		{name: "username policy is constrained", family: "ldap", provider: ExternalProvider{Name: "directory", DisplayName: "Directory", UsernamePolicy: UsernamePolicy{Mode: "automatic"}}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateProvider(test.family, test.provider)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateProvider() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}
