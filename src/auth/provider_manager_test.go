package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

type memoryProviderRepository struct {
	families map[string]ProviderFamily
	loadErr  error
	saveErr  error
}

func (r *memoryProviderRepository) LoadExternalProviders(context.Context) (map[string]ProviderFamily, error) {
	return cloneFamilies(r.families), r.loadErr
}

func (r *memoryProviderRepository) SaveExternalProviders(_ context.Context, families map[string]ProviderFamily) error {
	r.families = cloneFamilies(families)
	return r.saveErr
}

func TestProviderManagerLifecycleAndProtocolOperations(t *testing.T) {
	ctx := context.Background()
	repo := &memoryProviderRepository{families: map[string]ProviderFamily{
		"oidc": {Providers: []ExternalProvider{{Name: "work", DisplayName: "Work", OIDC: OIDCSettings{Issuer: "https://id.example.test", ClientID: "client", ClientSecret: "saved"}}}},
		"saml": {Providers: []ExternalProvider{{Name: "staff", DisplayName: "Staff", Enabled: true, SAML: SAMLSettings{IDPMetadataXML: "<metadata/>"}}}},
	}}
	manager, err := NewProviderManager(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(manager.Providers("ldap")) != 0 {
		t.Fatal("missing provider family was not initialized")
	}
	if got := manager.Providers("oidc"); len(got) != 1 || got[0].Name != "work" {
		t.Fatalf("providers = %+v", got)
	}
	if provider, ok := manager.Provider("oidc", "work"); !ok || provider.OIDC.ClientSecret != "saved" {
		t.Fatalf("provider lookup = %+v, %v", provider, ok)
	}
	if manager.FamilyEnabled("oidc") {
		t.Fatal("new family unexpectedly enabled")
	}
	if err := manager.SaveProvider(ctx, "oidc", ExternalProvider{Name: "work", DisplayName: "Work Updated", OIDC: OIDCSettings{Issuer: "https://id.example.test", ClientID: "client"}}); err != nil {
		t.Fatal(err)
	}
	if got := manager.Providers("oidc")[0].OIDC.ClientSecret; got != "saved" {
		t.Fatalf("empty update discarded stored client secret: %q", got)
	}
	if err := manager.SaveProvider(ctx, "ldap", ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "ldaps://directory.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})"}}); err != nil {
		t.Fatal(err)
	}
	if err := manager.SetEnabled(ctx, "ldap", "directory", true); err != nil {
		t.Fatal(err)
	}
	if err := manager.SetFamilyEnabled(ctx, "ldap", true); err != nil || !manager.FamilyEnabled("ldap") {
		t.Fatalf("enable LDAP family: enabled=%v err=%v", manager.FamilyEnabled("ldap"), err)
	}
	var ensured []string
	manager.SetProtocolOperations(
		func(context.Context, string, ExternalProvider) error { return nil },
		func(context.Context, string) ([]byte, error) { return []byte("metadata"), nil },
		func(_ context.Context, name string) error { ensured = append(ensured, name); return nil },
		func(context.Context, string, string, string) error { return nil },
		func(_ context.Context, name string) error { ensured = append(ensured, name); return nil },
	)
	if err := manager.SetFamilyEnabled(ctx, "saml", true); err != nil {
		t.Fatal(err)
	}
	if err := manager.SaveProvider(ctx, "saml", ExternalProvider{Name: "staff", DisplayName: "Staff", Enabled: true, SAML: SAMLSettings{IDPMetadataXML: "<metadata/>"}}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ensured, []string{"staff", "staff"}) {
		t.Fatalf("certificate ensure calls = %v", ensured)
	}
	if data, err := manager.SAMLMetadata("staff"); err != nil || string(data) != "metadata" {
		t.Fatalf("SAML metadata = %q, %v", data, err)
	}
	if err := manager.TestProvider(ctx, "ldap", ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "ldaps://directory.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})"}}); err != nil {
		t.Fatal(err)
	}
	if err := manager.RegenerateSAMLCertificate(ctx, "staff"); err != nil {
		t.Fatal(err)
	}
	if err := manager.UploadSAMLCertificate(ctx, "staff", "cert", "key"); err != nil {
		t.Fatal(err)
	}
	if err := manager.DeleteProvider(ctx, "ldap", "directory"); err != nil || len(manager.Providers("ldap")) != 0 {
		t.Fatalf("delete provider: providers=%+v err=%v", manager.Providers("ldap"), err)
	}
}

func TestProviderManagerLoginAndLogoutOperations(t *testing.T) {
	ctx := context.Background()
	manager, err := NewProviderManager(ctx, &memoryProviderRepository{families: map[string]ProviderFamily{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.BeginOIDC(ctx, "work", "https://app.example.test/callback"); err == nil {
		t.Fatal("missing OIDC operation succeeded")
	}
	if _, err := manager.CompleteOIDC(ctx, "work", "state", "code"); err == nil {
		t.Fatal("missing OIDC callback succeeded")
	}
	if _, err := manager.AuthenticateLDAP(ctx, "directory", "user", "password"); err == nil {
		t.Fatal("missing LDAP operation succeeded")
	}
	if _, _, err := manager.BeginSAML(ctx, "staff", "https://app.example.test/acs"); err == nil {
		t.Fatal("missing SAML operation succeeded")
	}
	if _, err := manager.CompleteSAML(ctx, "staff", "state", httptest.NewRequest("POST", "/acs", nil)); err == nil {
		t.Fatal("missing SAML callback succeeded")
	}
	if _, err := manager.OIDCLogoutURL(ctx, "work", "https://app.example.test/"); err == nil {
		t.Fatal("missing OIDC logout operation succeeded")
	}
	if _, _, _, err := manager.ValidateOIDCLogout(ctx, "work", "token"); err == nil {
		t.Fatal("missing OIDC logout validator succeeded")
	}
	wantIdentity := ExternalIdentity{Source: "oidc:work", ExternalID: "sub"}
	manager.SetLoginOperations(
		func(context.Context, string, string) (string, string, error) { return "https://idp", "state", nil },
		func(context.Context, string, string, string) (ExternalIdentity, error) { return wantIdentity, nil },
		func(context.Context, string, string, string) (ExternalIdentity, error) { return wantIdentity, nil },
		func(context.Context, string, string) (string, string, error) { return "https://idp/saml", "relay", nil },
		func(context.Context, string, string, *http.Request) (ExternalIdentity, error) {
			return wantIdentity, nil
		},
	)
	manager.SetOIDCLogoutOperations(
		func(context.Context, string, string) (string, error) { return "https://idp/logout", nil },
		func(context.Context, string, string) (string, string, string, error) {
			return "work", "sid", "sub", nil
		},
	)
	if url, state, err := manager.BeginOIDC(ctx, "work", "callback"); err != nil || url == "" || state != "state" {
		t.Fatalf("begin OIDC = %q %q %v", url, state, err)
	}
	if identity, err := manager.CompleteOIDC(ctx, "work", "state", "code"); err != nil || identity.ExternalID != "sub" {
		t.Fatalf("complete OIDC = %+v %v", identity, err)
	}
	if identity, err := manager.AuthenticateLDAP(ctx, "directory", "user", "password"); err != nil || identity.ExternalID != "sub" {
		t.Fatalf("authenticate LDAP = %+v %v", identity, err)
	}
	if url, relay, err := manager.BeginSAML(ctx, "staff", "callback"); err != nil || url == "" || relay != "relay" {
		t.Fatalf("begin SAML = %q %q %v", url, relay, err)
	}
	if identity, err := manager.CompleteSAML(ctx, "staff", "relay", httptest.NewRequest("POST", "/acs", nil)); err != nil || identity.ExternalID != "sub" {
		t.Fatalf("complete SAML = %+v %v", identity, err)
	}
	if url, err := manager.OIDCLogoutURL(ctx, "work", "return"); err != nil || url == "" {
		t.Fatalf("OIDC logout URL = %q %v", url, err)
	}
	if provider, sid, sub, err := manager.ValidateOIDCLogout(ctx, "work", "token"); err != nil || provider != "work" || sid != "sid" || sub != "sub" {
		t.Fatalf("validate logout = %q %q %q %v", provider, sid, sub, err)
	}
}

func TestProviderManagerErrorsAndPersistenceFailures(t *testing.T) {
	ctx := context.Background()
	if _, err := NewProviderManager(ctx, nil); err == nil {
		t.Fatal("nil repository succeeded")
	}
	loadFailure := errors.New("load failure")
	if _, err := NewProviderManager(ctx, &memoryProviderRepository{loadErr: loadFailure}); !errors.Is(err, loadFailure) {
		t.Fatalf("load error = %v", err)
	}
	repo := &memoryProviderRepository{families: map[string]ProviderFamily{}}
	manager, err := NewProviderManager(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.SetEnabled(ctx, "other", "name", true); err == nil {
		t.Fatal("unknown family was accepted")
	}
	if err := manager.SetEnabled(ctx, "ldap", "missing", true); err == nil {
		t.Fatal("missing provider was enabled")
	}
	if err := manager.SetFamilyEnabled(ctx, "other", true); err == nil {
		t.Fatal("unknown family was enabled")
	}
	if err := manager.DeleteProvider(ctx, "other", "missing"); err == nil {
		t.Fatal("unknown family accepted provider deletion")
	}
	if err := manager.DeleteProvider(ctx, "ldap", "missing"); err == nil {
		t.Fatal("missing provider was deleted")
	}
	repo.saveErr = errors.New("save failure")
	if err := manager.SetFamilyEnabled(ctx, "ldap", true); !errors.Is(err, repo.saveErr) {
		t.Fatalf("save error = %v", err)
	}
	if err := manager.SaveProvider(ctx, "radius", ExternalProvider{Name: "bad", DisplayName: "Bad"}); err == nil {
		t.Fatal("invalid provider family passed validation")
	}
	if err := manager.TestProvider(ctx, "ldap", ExternalProvider{Name: "bad", DisplayName: "Bad"}); err == nil {
		t.Fatal("invalid provider test was accepted")
	}
	if err := manager.TestProvider(ctx, "ldap", ExternalProvider{Name: "directory", DisplayName: "Directory", LDAP: LDAPSettings{Server: "ldaps://directory.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})"}}); err == nil {
		t.Fatal("missing provider test operation succeeded")
	}
	if _, err := manager.SAMLMetadata("staff"); err == nil {
		t.Fatal("missing metadata operation succeeded")
	}
	if err := manager.RegenerateSAMLCertificate(ctx, "staff"); err == nil {
		t.Fatal("missing certificate regeneration succeeded")
	}
	if err := manager.UploadSAMLCertificate(ctx, "staff", "cert", "key"); err == nil {
		t.Fatal("missing certificate upload succeeded")
	}
}
