package config

import (
	"testing"
	"time"
)

func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("JWKS_ENDPOINT", "https://keycloak.example.test/certs")
	t.Setenv("JWT_ISSUER", "https://keycloak.example.test/realms/test")
}

func TestMappingPatternsTTLDefaultsToThirtySeconds(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MappingPatternsTTL != 30*time.Second {
		t.Fatalf("MappingPatternsTTL = %v, want 30s", cfg.MappingPatternsTTL)
	}
}

func TestMappingPatternsTTLComesFromTheEnvironment(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("MAPPING_PATTERNS_TTL_SECONDS", "5")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MappingPatternsTTL != 5*time.Second {
		t.Fatalf("MappingPatternsTTL = %v, want 5s", cfg.MappingPatternsTTL)
	}
}

func TestMappingPatternsTTLRejectsInvalidValues(t *testing.T) {
	for _, value := range []string{"0", "-1", "abc", "1.5"} {
		setRequiredEnv(t)
		t.Setenv("MAPPING_PATTERNS_TTL_SECONDS", value)
		if _, err := Load(); err == nil {
			t.Errorf("MAPPING_PATTERNS_TTL_SECONDS=%q must be rejected", value)
		}
	}
}

func TestMappingTimeoutKeepsItsDefaultAndOverride(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil || cfg.MappingTimeout != 500*time.Millisecond {
		t.Fatalf("default MappingTimeout = %v, %v; want 500ms", cfg.MappingTimeout, err)
	}
	t.Setenv("MAPPING_TIMEOUT_MS", "250")
	cfg, err = Load()
	if err != nil || cfg.MappingTimeout != 250*time.Millisecond {
		t.Fatalf("MappingTimeout = %v, %v; want 250ms", cfg.MappingTimeout, err)
	}
}

func TestJWKSMinRefreshIntervalDefaultsToTenSeconds(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWKSMinRefreshInterval != 10*time.Second {
		t.Fatalf("JWKSMinRefreshInterval = %v, want 10s", cfg.JWKSMinRefreshInterval)
	}
}

func TestJWKSMinRefreshIntervalComesFromTheEnvironment(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("JWKS_MIN_REFRESH_INTERVAL_SECONDS", "30")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.JWKSMinRefreshInterval != 30*time.Second {
		t.Fatalf("JWKSMinRefreshInterval = %v, want 30s", cfg.JWKSMinRefreshInterval)
	}
}

func TestJWKSMinRefreshIntervalRejectsInvalidValues(t *testing.T) {
	for _, value := range []string{"0", "-1", "abc", "1.5"} {
		setRequiredEnv(t)
		t.Setenv("JWKS_MIN_REFRESH_INTERVAL_SECONDS", value)
		if _, err := Load(); err == nil {
			t.Errorf("JWKS_MIN_REFRESH_INTERVAL_SECONDS=%q must be rejected", value)
		}
	}
}
