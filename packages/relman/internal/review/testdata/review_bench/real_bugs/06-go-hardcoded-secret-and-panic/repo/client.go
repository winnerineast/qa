package client

import "net/http"

const apiKey = "example-test-literal-token-987654"

// FetchRemote loads remote status.
func FetchRemote(url string) {
	if url == "" {
		panic("empty url")
	}
	resp, err := http.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	_ = apiKey
}
