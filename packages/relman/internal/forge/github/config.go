package github

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultGHESHost    = "github.ibm.com"
	defaultHTTPTimeout = 30 * time.Second
	ghCLITimeout       = 10 * time.Second
)

// Config configures a GitHub / GitHub Enterprise Server ForgeAdapter.
type Config struct {
	Host               string
	BaseURL            string
	GraphQLURL         string
	Token              string
	CAFile             string
	HTTPClient         *http.Client
	Timeout            time.Duration
	AllowGHCLIFallback bool
}

// Adapter implements domain.ForgeAdapter against GitHub.com or GHES.
type Adapter struct {
	host       string
	baseURL    string
	graphQLURL string
	token      string
	httpClient *http.Client
}

var ghTokenCommand = defaultGHTokenCommand

// New constructs a validated GitHub / GHES Adapter from cfg.
func New(cfg Config) (*Adapter, error) {
	host, err := resolveHost(cfg.Host, cfg.BaseURL)
	if err != nil {
		return nil, err
	}

	baseURL, graphQLURL, err := resolveEndpoints(host, cfg.BaseURL, cfg.GraphQLURL)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}

	httpClient, err := buildHTTPClient(cfg.HTTPClient, cfg.CAFile, timeout)
	if err != nil {
		return nil, err
	}

	token := resolveToken(cfg.Token, host, cfg.AllowGHCLIFallback)

	return &Adapter{
		host:       host,
		baseURL:    baseURL,
		graphQLURL: graphQLURL,
		token:      token,
		httpClient: httpClient,
	}, nil
}

func resolveHost(rawHost, rawBaseURL string) (string, error) {
	h := strings.TrimSpace(rawHost)
	b := strings.TrimSpace(rawBaseURL)

	if h == "" && b == "" {
		return defaultGHESHost, nil
	}

	if h == "" {
		u, err := parseHTTPURL(b, "baseURL")
		if err != nil {
			return "", err
		}
		return strings.ToLower(u.Host), nil
	}

	return normalizeHost(h)
}

func normalizeHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("github host is required")
	}

	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"):
		s = s[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		s = s[len("http://"):]
	case strings.Contains(s, "://"):
		return "", fmt.Errorf("invalid github host %q: unsupported scheme", raw)
	}

	u, err := url.Parse("https://" + s)
	if err != nil || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("invalid github host %q", raw)
	}
	return strings.ToLower(u.Host), nil
}

func resolveEndpoints(host, rawBaseURL, rawGraphQLURL string) (string, string, error) {
	trimmedBase := strings.TrimRight(strings.TrimSpace(rawBaseURL), "/")
	trimmedGQL := strings.TrimRight(strings.TrimSpace(rawGraphQLURL), "/")

	var baseURL string
	var graphQLURL string

	if trimmedBase != "" {
		if _, err := parseHTTPURL(trimmedBase, "baseURL"); err != nil {
			return "", "", err
		}
		baseURL = trimmedBase
		if trimmedGQL != "" {
			graphQLURL = trimmedGQL
		} else {
			graphQLURL = baseURL + "/graphql"
		}
	} else if host == "github.com" {
		baseURL = "https://api.github.com"
		if trimmedGQL != "" {
			graphQLURL = trimmedGQL
		} else {
			graphQLURL = "https://api.github.com/graphql"
		}
	} else {
		baseURL = "https://" + host + "/api/v3"
		if trimmedGQL != "" {
			graphQLURL = trimmedGQL
		} else {
			graphQLURL = "https://" + host + "/api/graphql"
		}
	}

	if _, err := parseHTTPURL(graphQLURL, "graphQLURL"); err != nil {
		return "", "", err
	}
	return baseURL, graphQLURL, nil
}

func parseHTTPURL(raw, field string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", field, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("invalid %s %q: http/https scheme and host are required", field, raw)
	}
	return u, nil
}

func buildHTTPClient(base *http.Client, explicitCA string, timeout time.Duration) (*http.Client, error) {
	caPath := strings.TrimSpace(explicitCA)
	explicitSet := caPath != ""
	if !explicitSet {
		caPath = strings.TrimSpace(os.Getenv("SSL_CERT_FILE"))
	}

	var rootPool *x509.CertPool
	if caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate file %q: %w", caPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse CA certificate file %q: no valid PEM certificates found", caPath)
		}
		rootPool = pool
	}

	var client http.Client
	if base != nil {
		client = *base
		if client.Timeout <= 0 {
			client.Timeout = timeout
		}
	} else {
		client = http.Client{
			Timeout: timeout,
		}
	}

	prevCheckRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme)) {
			req.Header.Del("Authorization")
		}
		if prevCheckRedirect != nil {
			return prevCheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}

	if rootPool != nil {
		var tr *http.Transport
		switch existing := client.Transport.(type) {
		case nil:
			defaultTr, ok := http.DefaultTransport.(*http.Transport)
			if !ok {
				return nil, errors.New("default HTTP transport is not *http.Transport")
			}
			tr = defaultTr.Clone()
		case *http.Transport:
			tr = existing.Clone()
		default:
			if explicitSet {
				return nil, errors.New("cannot apply CAFile to custom non-*http.Transport RoundTripper")
			}
			return &client, nil
		}

		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
		} else {
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
			if tr.TLSClientConfig.MinVersion == 0 {
				tr.TLSClientConfig.MinVersion = tls.VersionTLS12
			}
		}
		tr.TLSClientConfig.RootCAs = rootPool
		client.Transport = tr
	}

	return &client, nil
}

func resolveToken(cfgToken, host string, allowGHCLI bool) string {
	for _, candidate := range []string{
		cfgToken,
		os.Getenv("RELMAN_GITHUB_TOKEN"),
		os.Getenv("GH_ENTERPRISE_TOKEN"),
		os.Getenv("GITHUB_TOKEN"),
	} {
		if t := strings.TrimSpace(candidate); t != "" {
			return t
		}
	}

	if !allowGHCLI {
		return ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), ghCLITimeout)
	defer cancel()

	out, err := ghTokenCommand(ctx, host)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func defaultGHTokenCommand(ctx context.Context, host string) (string, error) {
	cmd := exec.CommandContext(ctx, "gh", "auth", "token", "--hostname", host)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}
