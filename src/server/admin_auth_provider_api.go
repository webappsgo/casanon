package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/casanon/src/auth"
)

type authProviderAPIInput struct {
	Provider     auth.ExternalProvider `json:"provider"`
	ClientSecret string                `json:"client_secret"`
	BindPassword string                `json:"bind_password"`
}

func (s *Server) adminAuthProviderAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if s.options.ExternalAuth == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "External authentication is unavailable."))
		return
	}
	family, name := r.PathValue("family"), r.PathValue("provider")
	if !validExternalAuthFamily(family) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The provider family does not exist."))
		return
	}
	switch r.Method {
	case http.MethodGet:
		if name == "" {
			providers := s.options.ExternalAuth.Providers(family)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"enabled": s.options.ExternalAuth.FamilyEnabled(family), "providers": providers}})
			return
		}
		provider, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The provider does not exist."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": provider})
	case http.MethodPost:
		if name != "" {
			writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Create providers at the family endpoint."))
			return
		}
		input, err := decodeAuthProviderAPI(w, r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", "The provider request is invalid."))
			return
		}
		provider := input.Provider
		provider.OIDC.ClientSecret = input.ClientSecret
		provider.LDAP.BindPassword = input.BindPassword
		if _, exists := s.options.ExternalAuth.Provider(family, provider.Name); exists {
			writeJSON(w, http.StatusConflict, apiError("PROVIDER_EXISTS", "A provider with that name already exists."))
			return
		}
		if err := auth.ValidateProvider(family, provider); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
		if err := s.options.ExternalAuth.SaveProvider(r.Context(), family, provider); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SAVE_FAILED", "The provider could not be saved."))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.created", family, provider.Name)
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"provider": provider}})
	case http.MethodPatch:
		if name == "" {
			writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Update a named provider."))
			return
		}
		current, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The provider does not exist."))
			return
		}
		input, err := decodeAuthProviderAPI(w, r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", "The provider request is invalid."))
			return
		}
		provider := input.Provider
		if provider.Name != "" && provider.Name != name {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "A provider name cannot be changed."))
			return
		}
		provider.Name = name
		provider = mergeExternalAuthSecrets(provider, current, family)
		if input.ClientSecret != "" {
			provider.OIDC.ClientSecret = input.ClientSecret
		}
		if input.BindPassword != "" {
			provider.LDAP.BindPassword = input.BindPassword
		}
		provider.Enabled = current.Enabled
		if err := auth.ValidateProvider(family, provider); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
		if err := s.options.ExternalAuth.SaveProvider(r.Context(), family, provider); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SAVE_FAILED", "The provider could not be saved."))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.updated", family, name)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": provider})
	case http.MethodDelete:
		if name == "" {
			writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Delete a named provider."))
			return
		}
		current, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The provider does not exist."))
			return
		}
		if err := s.options.ExternalAuth.DeleteProvider(r.Context(), family, name); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("DELETE_FAILED", "The provider could not be removed."))
			return
		}
		if family == "saml" || (family == "oidc" && current.OIDC.RevokeSessionsOnDelete) {
			if _, err := s.store.DeleteSessionsBySource(r.Context(), family+":"+name); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, apiError("SESSION_REVOCATION_FAILED", "The provider was removed, but its sessions could not be revoked."))
				return
			}
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.deleted", family, name)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"deleted": true}})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET, POST, PATCH, or DELETE."))
	}
}

func decodeAuthProviderAPI(w http.ResponseWriter, r *http.Request) (authProviderAPIInput, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input authProviderAPIInput
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
		return authProviderAPIInput{}, errors.New("invalid provider JSON")
	}
	if strings.TrimSpace(input.Provider.Name) == "" || strings.TrimSpace(input.Provider.DisplayName) == "" {
		return authProviderAPIInput{}, errors.New("provider name and display name are required")
	}
	return input, nil
}

func (s *Server) adminAuthProviderTestAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	family, name := r.PathValue("family"), r.PathValue("provider")
	if s.options.ExternalAuth == nil || !validExternalAuthFamily(family) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The provider does not exist."))
		return
	}
	provider, found := s.options.ExternalAuth.Provider(family, name)
	if !found {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The provider does not exist."))
		return
	}
	if err := s.options.ExternalAuth.TestProvider(r.Context(), family, provider); err != nil {
		s.recordExternalAuthAudit(r, admin, "auth.provider.test_failed", family, name)
		writeJSON(w, http.StatusUnprocessableEntity, apiError("PROVIDER_TEST_FAILED", "The provider test failed."))
		return
	}
	s.recordExternalAuthAudit(r, admin, "auth.provider.tested", family, name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"valid": true}})
}

func (s *Server) adminAuthProviderMetadataAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if s.options.ExternalAuth == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "External authentication is unavailable."))
		return
	}
	name := r.PathValue("provider")
	metadata, err := s.options.ExternalAuth.SAMLMetadata(name)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "SAML metadata is unavailable."))
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="saml-metadata.xml"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(metadata)
}

func (s *Server) adminAuthProviderCertificateAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if s.options.ExternalAuth == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "External authentication is unavailable."))
		return
	}
	name := r.PathValue("provider")
	if err := r.ParseMultipartForm(1 << 20); err == nil && r.FormValue("mode") == "upload" {
		certFile, _, certErr := r.FormFile("certificate")
		keyFile, _, keyErr := r.FormFile("private_key")
		if certErr != nil || keyErr != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide both PEM certificate and private key files."))
			return
		}
		defer func() { _ = certFile.Close() }()
		defer func() { _ = keyFile.Close() }()
		cert, certErr := io.ReadAll(io.LimitReader(certFile, 1<<20+1))
		key, keyErr := io.ReadAll(io.LimitReader(keyFile, 1<<20+1))
		if certErr != nil || keyErr != nil || len(cert) > 1<<20 || len(key) > 1<<20 {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The certificate upload is invalid."))
			return
		}
		if err := s.options.ExternalAuth.UploadSAMLCertificate(r.Context(), name, string(cert), string(key)); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The certificate and private key could not be validated."))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.saml.certificate_uploaded", "saml", name)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"updated": true}})
		return
	}
	if err := decodeAuthProviderMode(w, r); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", "Use mode=generate or multipart mode=upload."))
		return
	}
	if err := s.options.ExternalAuth.RegenerateSAMLCertificate(r.Context(), name); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("CERTIFICATE_FAILED", "The SAML certificate could not be generated."))
		return
	}
	s.recordExternalAuthAudit(r, admin, "auth.saml.certificate_regenerated", "saml", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"updated": true}})
}

func decodeAuthProviderMode(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		Mode string `json:"mode"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF || input.Mode != "generate" {
		return errors.New("mode must be generate")
	}
	return nil
}
