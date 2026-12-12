package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

type readLineResult struct {
	line []byte
	err  error
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes
// serialized JSON responses to w. It returns nil on EOF or context cancellation.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	if ctx.Err() != nil {
		return nil
	}

	ch := make(chan readLineResult, 1)
	done := make(chan struct{})
	defer close(done)

	go func() {
		br := bufio.NewReader(r)
		for {
			line, err := br.ReadBytes('\n')
			select {
			case ch <- readLineResult{line: line, err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var writeMu sync.Mutex
	writeResp := func(resp *Response) error {
		if resp == nil {
			return nil
		}
		data, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = w.Write(data)
		return err
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case res, ok := <-ch:
			if !ok {
				return nil
			}
			trimmed := bytes.TrimSpace(res.line)
			if len(trimmed) > 0 {
				var req Request
				if err := json.Unmarshal(trimmed, &req); err != nil {
					if werr := writeResp(&Response{
						JSONRPC: JSONRPCVersion,
						Error: &RPCError{
							Code:    ErrCodeParse,
							Message: "parse error: malformed JSON",
						},
					}); werr != nil {
						return werr
					}
				} else {
					resp := s.HandleRequest(ctx, req)
					if resp != nil {
						if werr := writeResp(resp); werr != nil {
							return werr
						}
					}
				}
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				return res.err
			}
		}
	}
}
