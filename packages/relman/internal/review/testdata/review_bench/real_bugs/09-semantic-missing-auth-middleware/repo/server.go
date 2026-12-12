package server

import "net/http"

func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Admin") == "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RegisterAdminRoutes(mux *http.ServeMux) {
	mux.Handle("/admin/audit", requireAdmin(http.HandlerFunc(auditHandler)))
	mux.HandleFunc("/admin/users", usersHandler)
}

func auditHandler(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
func usersHandler(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
