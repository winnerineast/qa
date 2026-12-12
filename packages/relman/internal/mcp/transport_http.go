package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const maxHTTPBodyBytes = 1 << 20

// HTTPHandler returns an http.Handler implementing MCP Streamable HTTP POST
// request/notification handling with Origin/Content-Type checks and a 1 MiB body limit.
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !originAllowed(r) {
			writeHTTPError(w, http.StatusForbidden, nil, ErrCodeInvalidRequest, "forbidden origin")
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(mediaType, "application/json") {
			writeHTTPError(w, http.StatusUnsupportedMediaType, nil, ErrCodeInvalidRequest, "unsupported media type: expected application/json")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes)
		defer r.Body.Close()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeHTTPError(w, http.StatusRequestEntityTooLarge, nil, ErrCodeInvalidRequest, "request body exceeds 1 MiB limit")
				return
			}
			writeHTTPError(w, http.StatusBadRequest, nil, ErrCodeParse, "failed to read request body")
			return
		}

		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			writeHTTPError(w, http.StatusBadRequest, nil, ErrCodeParse, "parse error: empty request body")
			return
		}

		var req Request
		if err := json.Unmarshal(trimmed, &req); err != nil {
			writeHTTPError(w, http.StatusBadRequest, nil, ErrCodeParse, "parse error: malformed JSON")
			return
		}

		resp := s.HandleRequest(r.Context(), req)
		if resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		encoded, err := json.Marshal(resp)
		if err != nil {
			writeHTTPError(w, http.StatusInternalServerError, req.ID, ErrCodeInternal, "failed to encode response")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encoded)
	})
}

func writeHTTPError(w http.ResponseWriter, statusCode int, id json.RawMessage, rpcCode int, message string) {
	payload, err := json.Marshal(Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    rpcCode,
			Message: message,
		},
	})
	if err != nil {
		http.Error(w, message, statusCode)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(payload)
}

func originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return false
	}

	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return false
	}
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}

	origName, origPort := SplitHostPortWithDefault(u.Host, u.Scheme)
	reqName, reqPort := SplitHostPortWithDefault(reqHost, u.Scheme)
	return isLoopbackName(origName) && isLoopbackName(reqName) && origPort == reqPort
}

// SplitHostPortWithDefault splits hostport into lowercase host and port, defaulting to 443/80 by scheme.
func SplitHostPortWithDefault(hostport, scheme string) (string, string) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
		if strings.EqualFold(scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
		return strings.ToLower(host), port
	}
	return strings.ToLower(strings.Trim(host, "[]")), port
}

func isLoopbackName(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
