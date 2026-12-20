package server

import (
	"net/http"
	"net/url"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) wellKnownChangePassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Cookie")
	target := "/server/auth/password/forgot"
	if s.store != nil {
		if cookie, err := r.Cookie("casanon_admin_session"); err == nil {
			var admin storage.Admin
			var sessionErr error
			if r.Method == http.MethodHead {
				admin, sessionErr = s.store.AdminForSessionReadOnly(r.Context(), cookie.Value)
			} else {
				admin, sessionErr = s.store.AdminForSession(r.Context(), cookie.Value)
			}
			if sessionErr == nil {
				adminPath := s.adminPath
				if adminPath == "" {
					adminPath = "administration"
				}
				target = "/server/" + url.PathEscape(adminPath) + "/" + url.PathEscape(admin.Username) + "/profile"
			}
		}
	}
	http.Redirect(w, r, target, http.StatusFound)
}
