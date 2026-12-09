package service

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/prefeitura-rio/cerbos-ext-authz/internal/cache"
	"github.com/prefeitura-rio/cerbos-ext-authz/internal/mapping"
)

// resolver is a mapping client that answers what the test says.
type resolver struct {
	action string
	err    error
}

func (r resolver) GetAction(context.Context, string, string) (string, *mapping.Mapping, error) {
	return r.action, nil, r.err
}

func decide(t *testing.T, r resolver, authHeader string) *AuthorizationResponse {
	t.Helper()
	captureLog(t)
	s := &Service{
		mappingClient: r,
		jwtParser:     citizenToken{},
		cache:         cache.NewMemoryCache(cache.Config{}),
	}
	resp, err := s.Authorize(context.Background(), &AuthorizationRequest{AuthHeader: authHeader, Method: "GET", Path: "/api/v1/things", Host: "services.example.test"})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	return resp
}

func TestPublicEndpointIsAllowedWithoutToken(t *testing.T) {
	resp := decide(t, resolver{action: "public"}, "")
	if !resp.Allowed || resp.Status != "allowed" {
		t.Fatalf("a public endpoint must be allowed without a token, got %+v", resp)
	}
}

func TestProtectedEndpointWithoutTokenIsDenied(t *testing.T) {
	for _, action := range []string{"authenticated", "things:read"} {
		resp := decide(t, resolver{action: action}, "")
		if resp.Allowed || resp.Status != "denied" || resp.Reason != "authentication required" {
			t.Errorf("%s without a token must be denied with authentication required, got %+v", action, resp)
		}
	}
}

func TestEndpointWithoutMappingIsDenied(t *testing.T) {
	for name, err := range map[string]error{
		"absent":  errors.New("no mapping found for GET /api/v1/things"),
		"timeout": fmt.Errorf("mapping lookup failed for GET /api/v1/things: %w", context.DeadlineExceeded),
		"error":   fmt.Errorf("mapping lookup failed for GET /api/v1/things: %w", errors.New("redis: connection refused")),
	} {
		for _, header := range []string{"", "Bearer x.y.z"} {
			resp := decide(t, resolver{err: err}, header)
			if resp.Allowed || resp.Status != "no_action_mapping" || resp.Reason != "no action mapping found for endpoint" {
				t.Errorf("%s (header %q) must be denied with no_action_mapping, got %+v", name, header, resp)
			}
		}
	}
}
