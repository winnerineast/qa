package gitlab

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const defaultHTTPTimeout = 30 * time.Second

// Config configures a SHIP-HATS / GitLab v4 API ForgeAdapter.
type Config struct {
	Host       string
	BaseURL    string
	Token      string
	CAFile     string
	HTTPClient *http.Client
	Timeout    time.Duration
}

// New constructs a validated GitLab ForgeAdapter.
func New(cfg Config) (*Adapter, error) {
	host, err := normalizeHost(cfg.Host)
	if err != nil {
		return nil, err
	}

	rawBase := strings.TrimSpace(cfg.BaseURL)
	if host == "" && rawBase != "" {
		extracted, extractErr := extractHostFromBaseURL(rawBase)
		if extractErr != nil {
			return nil, extractErr
		}
		host = extracted
	}
	if host == "" {
		return nil, errors.New("gitlab host is required")
	}

	baseURL, err := normalizeBaseURL(rawBase, host)
	if err != nil {
		return nil, err
	}

	token := resolveToken(cfg.Token)

	client := cfg.HTTPClient
	if client == nil {
		client, err = buildHTTPClient(cfg.CAFile, cfg.Timeout)
		if err != nil {
			return nil, err
		}
	}

	return &Adapter{
		host:    host,
		baseURL: baseURL,
		token:   token,
		client:  client,
	}, nil
}

func normalizeHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", nil
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil {
			return "", fmt.Errorf("invalid gitlab host: %w", err)
		}
		h = u.Host
	} else {
		h = strings.TrimRight(h, "/")
		if idx := strings.IndexByte(h, '/'); idx >= 0 {
			h = h[:idx]
		}
	}
	h = strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "/"))
	return h, nil
}

func extractHostFromBaseURL(rawBase string) (string, error) {
	candidate := strings.TrimSpace(rawBase)
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("invalid gitlab base URL: %w", err)
	}
	return strings.ToLower(strings.TrimSpace(u.Host)), nil
}

func normalizeBaseURL(rawBase, host string) (string, error) {
	if rawBase == "" {
		return "https://" + host + "/api/v4", nil
	}
	candidate := strings.TrimSpace(rawBase)
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("invalid gitlab base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid gitlab base URL scheme %q: expected http or https", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", errors.New("invalid gitlab base URL: host is required")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid gitlab base URL: query and fragment are not permitted")
	}

	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, "/api/v4") {
		path += "/api/v4"
	}
	return u.Scheme + "://" + u.Host + path, nil
}

func resolveToken(explicit string) string {
	if t := strings.TrimSpace(explicit); t != "" {
		return t
	}
	if t := strings.TrimSpace(os.Getenv("RELMAN_GITLAB_TOKEN")); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("GITLAB_TOKEN"))
}

func buildHTTPClient(explicitCA string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}

	caFile := strings.TrimSpace(explicitCA)
	if caFile == "" {
		caFile = strings.TrimSpace(os.Getenv("SSL_CERT_FILE"))
	}

	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("load CA file %q: %w", caFile, err)
		}
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse CA certificates from %q: no valid PEM certificates found", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme)) {
				req.Header.Del("PRIVATE-TOKEN")
			}
			return nil
		},
	}, nil
}
