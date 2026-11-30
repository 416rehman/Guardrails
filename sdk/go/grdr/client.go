// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

package grdr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPTimeout   = 15 * time.Second
	maxResponseBodyBytes = 8 * 1024 * 1024
	defaultPageSize      = 50
)

type ApiError struct {
	Status  int            `json:"status"`
	Code    string         `json:"code"`
	Reason  string         `json:"reason"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *ApiError) Error() string {
	return fmt.Sprintf("HTTP %d [%s/%s]: %s", e.Status, e.Code, e.Reason, e.Message)
}

type PageInfo struct {
	NextPageToken     string `json:"nextPageToken"`
	PrevPageToken     string `json:"prevPageToken"`
	TotalSizeEstimate uint64 `json:"totalSizeEstimate"`
	HasMore           bool   `json:"hasMore"`
}

type ClientOptions struct {
	BaseURL    string
	Token      string
	UserAgent  string
	HTTPClient *http.Client
}

type Client struct {
	baseURL    string
	token      string
	userAgent  string
	httpClient *http.Client
	mu         sync.Mutex
	etags      map[string]string
}

type callConfig struct {
	idempotencyKey string
	query          url.Values
}

// CallOption tunes one generated operation call.
type CallOption func(*callConfig)

func WithIdempotencyKey(key string) CallOption {
	return func(c *callConfig) { c.idempotencyKey = key }
}

func WithPageSize(size int) CallOption {
	return func(c *callConfig) { c.query.Set("page_size", fmt.Sprintf("%d", size)) }
}

func WithPageToken(token string) CallOption {
	return func(c *callConfig) { c.query.Set("page_token", token) }
}

func WithFilter(expr string) CallOption {
	return func(c *callConfig) { c.query.Set("filter", expr) }
}

func WithOrderBy(expr string) CallOption {
	return func(c *callConfig) { c.query.Set("order_by", expr) }
}

func newCallConfig(opts []CallOption) *callConfig {
	cfg := &callConfig{query: url.Values{}}
	for _, opt := range opts {
		opt(cfg)
	}
	return cfg
}

func NewClient(opts ClientOptions) *Client {
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: defaultHTTPTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "grdr-go/" + APIVersion
	}
	return &Client{
		baseURL:    strings.TrimRight(opts.BaseURL, "/"),
		token:      opts.Token,
		userAgent:  ua,
		httpClient: hc,
		etags:      make(map[string]string),
	}
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ResolvePath fills the {name} placeholders of an operation path with escaped values.
func ResolvePath(op Operation, pathParams []string) string {
	var out strings.Builder
	out.WriteString(APIPrefix)
	rest := op.Path
	next := 0
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			break
		}
		closeAt := strings.IndexByte(rest[open:], '}')
		if closeAt < 0 {
			break
		}
		out.WriteString(rest[:open])
		if next < len(pathParams) {
			out.WriteString(url.PathEscape(pathParams[next]))
		}
		next++
		rest = rest[open+closeAt+1:]
	}
	out.WriteString(rest)
	return out.String()
}

func hasBody(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}

// Invoke performs one operation of the generated table.
func (c *Client) Invoke(
	ctx context.Context,
	op Operation,
	pathParams []string,
	body map[string]any,
	opts ...CallOption,
) (map[string]any, error) {
	return c.invoke(ctx, op, pathParams, body, newCallConfig(opts))
}

func (c *Client) invoke(
	ctx context.Context,
	op Operation,
	pathParams []string,
	body map[string]any,
	cfg *callConfig,
) (map[string]any, error) {
	target := ResolvePath(op, pathParams)
	if len(cfg.query) > 0 {
		target += "?" + cfg.query.Encode()
	}
	var payload any
	if hasBody(op.Method) {
		if body == nil {
			body = map[string]any{}
		}
		payload = body
	}
	var headers map[string]string
	if op.Idempotent {
		key := cfg.idempotencyKey
		if key == "" {
			key = newIdempotencyKey()
		}
		headers = map[string]string{"Idempotency-Key": key}
	}
	_, out, _, err := c.Request(ctx, op.Method, target, payload, headers)
	return out, err
}

// Iterate returns every item of a collection operation, following cursors when it paginates.
func (c *Client) Iterate(
	ctx context.Context,
	op Operation,
	pathParams []string,
	opts ...CallOption,
) ([]map[string]any, error) {
	if op.ItemsField == "" {
		return nil, fmt.Errorf("operation %s does not return a collection", op.ID)
	}
	cfg := newCallConfig(opts)
	if op.Paginated && cfg.query.Get("page_size") == "" {
		WithPageSize(defaultPageSize)(cfg)
	}
	var all []map[string]any
	for {
		page, err := c.invoke(ctx, op, pathParams, nil, cfg)
		if err != nil {
			return nil, err
		}
		if rawItems, ok := page[op.ItemsField].([]any); ok {
			for _, item := range rawItems {
				if m, ok := item.(map[string]any); ok {
					all = append(all, m)
				}
			}
		}
		next := ""
		if info, ok := page["pageInfo"].(map[string]any); ok && op.Paginated {
			next, _ = info["nextPageToken"].(string)
		}
		if next == "" {
			return all, nil
		}
		WithPageToken(next)(cfg)
	}
}

// GetConditional issues a GET with If-None-Match and reports modified=false on 304.
func (c *Client) GetConditional(
	ctx context.Context,
	op Operation,
	pathParams []string,
) (bool, map[string]any, error) {
	target := ResolvePath(op, pathParams)
	c.mu.Lock()
	etag := c.etags[target]
	c.mu.Unlock()
	var hdr map[string]string
	if etag != "" {
		hdr = map[string]string{"If-None-Match": etag}
	}
	status, out, respHdr, err := c.Request(ctx, http.MethodGet, target, nil, hdr)
	if err != nil {
		return false, nil, err
	}
	if status == http.StatusNotModified {
		return false, nil, nil
	}
	if next := respHdr.Get("ETag"); next != "" {
		c.mu.Lock()
		c.etags[target] = next
		c.mu.Unlock()
	}
	return true, out, nil
}

func (c *Client) Get(ctx context.Context, reqPath string) (map[string]any, error) {
	_, out, _, err := c.Request(ctx, http.MethodGet, reqPath, nil, nil)
	return out, err
}

func (c *Client) Mutate(
	ctx context.Context,
	method string,
	reqPath string,
	body any,
	idempotencyKey string,
) (map[string]any, error) {
	if idempotencyKey == "" {
		idempotencyKey = newIdempotencyKey()
	}
	_, out, _, err := c.Request(ctx, method, reqPath, body, map[string]string{
		"Idempotency-Key": idempotencyKey,
	})
	return out, err
}

func (c *Client) Request(
	ctx context.Context,
	method string,
	reqPath string,
	body any,
	extraHeaders map[string]string,
) (int, map[string]any, http.Header, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+reqPath, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return resp.StatusCode, nil, resp.Header, nil
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil, resp.Header, &ApiError{
			Status:  resp.StatusCode,
			Code:    "redirect_blocked",
			Reason:  "REDIRECT_BLOCKED",
			Message: "HTTP redirect blocked to protect Authorization header",
			Details: map[string]any{"location": resp.Header.Get("Location")},
		}
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	var out map[string]any
	if len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, &out); err != nil {
			out = map[string]any{"raw": string(respBytes)}
		}
	} else {
		out = map[string]any{}
	}
	if resp.StatusCode >= 400 {
		code, _ := out["code"].(string)
		reason, _ := out["reason"].(string)
		msg, _ := out["message"].(string)
		if msg == "" {
			msg = string(respBytes)
		}
		return resp.StatusCode, out, resp.Header, &ApiError{
			Status:  resp.StatusCode,
			Code:    code,
			Reason:  reason,
			Message: msg,
			Details: out,
		}
	}
	return resp.StatusCode, out, resp.Header, nil
}
