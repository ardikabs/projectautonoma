package diag

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
)

// Client queries a receptord local diagnostic Unix domain socket.
type Client struct {
	httpClient *http.Client
}

// NewClient returns a Client talking to the Unix domain socket at socketPath.
func NewClient(socketPath string) *Client {
	dialer := &net.Dialer{}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		httpClient: &http.Client{Transport: tr},
	}
}

// Health queries GET /v1/health.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var out HealthResponse
	err := c.get(ctx, "/v1/health", &out)
	return out, err
}

// Features queries GET /v1/features.
func (c *Client) Features(ctx context.Context) (FeaturesResponse, error) {
	var out FeaturesResponse
	err := c.get(ctx, "/v1/features", &out)
	return out, err
}

// Flows queries GET /v1/flows.
func (c *Client) Flows(ctx context.Context) (FlowsResponse, error) {
	var out FlowsResponse
	err := c.get(ctx, "/v1/flows", &out)
	return out, err
}

func (c *Client) get(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://receptord.local"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, string(body))
	}
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}
