package mapping

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/prefeitura-rio/cerbos-ext-authz/internal/logsafe"
)

// Client handles mapping service requests to resolve (path, method) -> action
type Client interface {
	GetAction(ctx context.Context, path, method string) (string, *Mapping, error)
}

// Mapping represents a mapping response from the mapping service
type Mapping struct {
	Action     string                 `json:"action"`
	Path       string                 `json:"path"`
	Method     string                 `json:"method"`
	Attributes map[string]interface{} `json:"attributes,omitempty"`
}

// RedisMapping represents the mapping data structure stored in Redis
type RedisMapping struct {
	ID          int    `json:"id"`
	Method      string `json:"method"`
	PathPattern string `json:"path_pattern"`
	ActionID    int    `json:"action_id"`
	ActionName  string `json:"action_name"`
	Description string `json:"description"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// Config holds mapping service client configuration
type Config struct {
	// Redis configuration
	RedisSentinelHosts   string
	RedisSentinelService string
	RedisPassword        string

	// Legacy HTTP configuration (for fallback if needed)
	BaseURL  string
	APIToken string

	// Timeout is the budget of one resolution (every Redis command it sends,
	// together). When it runs out the lookup fails and the request is denied.
	// Zero leaves the lookup bound only by the context of the request.
	Timeout time.Duration

	// PatternsTTL is how long the compiled patterns of a method (and the paths
	// found to have no mapping) stay in memory. Zero means 30 seconds.
	PatternsTTL time.Duration

	MockMode bool
}

// client implements the Client interface
type client struct {
	config      *Config
	redisClient *redis.Client
	httpClient  *http.Client // Kept for legacy/fallback support
	patterns    *patternCache
}

const (
	mappingsKey       = "heimdall:mappings:all"
	patternsKeyPrefix = "heimdall:mappings:patterns:"
	lookupKeyPrefix   = "heimdall:mappings:lookup:"
	lookupCacheTTL    = 5 * time.Minute

	// maxSkippedLogged is how many skipped mapping ids a load names in its log line.
	maxSkippedLogged = 10
)

// NewClient creates a new mapping service client
func NewClient(config *Config) Client {
	// Initialize Redis client if configuration is provided
	var redisClient *redis.Client
	if config.RedisSentinelHosts != "" && config.RedisSentinelService != "" {
		options := failoverOptions(config)
		redisClient = redis.NewFailoverClient(options)
		log.Printf("[MAPPING] Redis client initialized: sentinel=%s, hosts=%v",
			config.RedisSentinelService, options.SentinelAddrs)
	}

	return newClientWithRedis(config, redisClient)
}

// failoverOptions are the options of the Redis (Sentinel) client of the mappings.
func failoverOptions(config *Config) *redis.FailoverOptions {
	hosts := strings.Split(config.RedisSentinelHosts, ",")
	for i, host := range hosts {
		hosts[i] = strings.TrimSpace(host)
	}

	return &redis.FailoverOptions{
		MasterName:    config.RedisSentinelService,
		SentinelAddrs: hosts,
		Password:      config.RedisPassword,
		DB:            0,
		// Without it the client ignores the deadline of the context and a
		// blocked command waits for its own socket timeouts (and retries),
		// which would defeat the budget of the lookup (Config.Timeout).
		ContextTimeoutEnabled: true,
	}
}

// newClientWithRedis builds the client around an already created Redis client
// (nil when Redis is not configured).
func newClientWithRedis(config *Config, redisClient *redis.Client) *client {
	c := &client{
		config:      config,
		redisClient: redisClient,
		httpClient: &http.Client{
			Timeout: config.Timeout,
		},
	}
	c.patterns = newPatternCache(config.PatternsTTL, c.loadPatterns)
	return c
}

// GetAction resolves (path, method) to an action using Redis mappings
// Returns error if no mapping exists - caller should deny the request for security
func (c *client) GetAction(ctx context.Context, path, method string) (string, *Mapping, error) {
	if c.config.MockMode {
		return c.mockGetAction(path, method)
	}

	// If Redis is not configured, fail with clear error
	if c.redisClient == nil {
		return "", nil, fmt.Errorf("Redis mappings not configured - service unavailable")
	}

	// The resolution has its own budget: whatever the request context allows, it
	// gives up (and the request is denied) when Timeout runs out.
	if c.config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.config.Timeout)
		defer cancel()
	}

	action, mapping, err := c.getActionFromRedis(ctx, path, method)
	if err != nil {
		return "", nil, fmt.Errorf("mapping lookup failed for %s %s: %w", method, logsafe.Path(path), err)
	}

	if action == "" {
		return "", nil, fmt.Errorf("no mapping found for %s %s", method, logsafe.Path(path))
	}

	return action, mapping, nil
}

// getActionFromRedis resolves (path, method) in three steps:
//  1. a path already found to have no mapping (kept in memory with the patterns)
//     is denied without touching Redis;
//  2. the lookup key of the path (written by a previous match) gives the mapping
//     id, whose details are read from Redis;
//  3. otherwise the path is matched against the patterns of the method, which are
//     kept in memory with their regex compiled and read from Redis in a fixed
//     number of commands when they are not there or have expired.
func (c *client) getActionFromRedis(ctx context.Context, path, method string) (string, *Mapping, error) {
	// The path may carry a CPF (/citizen/<cpf>): the logs show it masked.
	pathLog := logsafe.Path(path)

	if c.patterns.knownAbsent(method, path) {
		log.Printf("[MAPPING] ✗ No mapping for %s %s (remembered absence)", method, pathLog)
		return "", nil, nil
	}

	cacheKey := lookupKeyPrefix + method + ":" + path
	mappingID, err := c.redisClient.Get(ctx, cacheKey).Result()
	if err == nil && mappingID != "" {
		log.Printf("[MAPPING] ✓ Cache HIT: %s %s -> mapping_%s", method, pathLog, mappingID)
		return c.getMappingDetails(ctx, mappingID, path, method)
	}
	if err != nil && !errors.Is(err, redis.Nil) && budgetSpent(ctx) {
		// Out of budget (or the caller left): deny, do not guess.
		return "", nil, budgetError(ctx)
	}

	return c.patternMatching(ctx, path, method)
}

// toMapping converts a Redis mapping to the Mapping the service uses.
func toMapping(redisMapping *RedisMapping, path, method string) *Mapping {
	return &Mapping{
		Action: redisMapping.ActionName,
		Path:   path,
		Method: method,
		Attributes: map[string]interface{}{
			"mapping_id":   redisMapping.ID,
			"path_pattern": redisMapping.PathPattern,
			"action_id":    redisMapping.ActionID,
			"description":  redisMapping.Description,
		},
	}
}

// getMappingDetails retrieves mapping details by ID from Redis
func (c *client) getMappingDetails(ctx context.Context, mappingID, originalPath, originalMethod string) (string, *Mapping, error) {
	log.Printf("[MAPPING] Fetching details: %s[mapping_%s]", mappingsKey, mappingID)

	mappingData, err := c.redisClient.HGet(ctx, mappingsKey, mappingID).Result()
	if err != nil {
		log.Printf("[MAPPING] ✗ Failed to get mapping details for ID %s: %v", mappingID, err)
		return "", nil, fmt.Errorf("failed to get mapping details for ID %s: %w", mappingID, err)
	}

	var redisMapping RedisMapping
	if err := json.Unmarshal([]byte(mappingData), &redisMapping); err != nil {
		log.Printf("[MAPPING] ✗ Failed to parse mapping data for ID %s: %v", mappingID, err)
		return "", nil, fmt.Errorf("failed to parse mapping data for ID %s: %w", mappingID, err)
	}

	log.Printf("[MAPPING] ✓ Resolved: %s %s -> %s (pattern: %s)", originalMethod, logsafe.Path(originalPath), redisMapping.ActionName, redisMapping.PathPattern)
	return redisMapping.ActionName, toMapping(&redisMapping, originalPath, originalMethod), nil
}

// patternMatching matches the path against the patterns of the method, in the
// order Heimdall lists them, and keeps the match in the lookup cache. The scan
// writes a single log line.
func (c *client) patternMatching(ctx context.Context, path, method string) (string, *Mapping, error) {
	set, err := c.patterns.get(ctx, method)
	if err != nil {
		log.Printf("[MAPPING] ✗ Failed to load patterns for method %q: %v", method, err)
		return "", nil, err
	}

	pathLog := logsafe.Path(path)
	matched := set.match(path)
	if matched == nil {
		set.markAbsent(path)
		log.Printf("[MAPPING] ✗ No pattern matches found for %s %s (cache miss, %d patterns tested)", method, pathLog, len(set.patterns))
		return "", nil, nil
	}

	// Cache the result for future lookups (5 minute TTL as per spec). The
	// resolution already has its answer: a failure to cache it only costs the
	// next lookup another scan.
	cacheKey := lookupKeyPrefix + method + ":" + path
	if err := c.redisClient.SetEx(ctx, cacheKey, matched.id, lookupCacheTTL).Err(); err != nil {
		log.Printf("[MAPPING] ✗ Failed to cache the lookup of %s %s: %v", method, pathLog, err)
	}

	log.Printf("[MAPPING] ✓ Pattern match (cache miss): %s %s -> %s (pattern: %s)", method, pathLog, matched.mapping.ActionName, matched.mapping.PathPattern)
	return matched.mapping.ActionName, toMapping(&matched.mapping, path, method), nil
}

// loadPatterns reads the patterns of a method from Redis with a fixed number of
// commands: the ordered id list and one HMGET with all the mappings. Mappings
// that are listed but missing, unreadable or with an invalid regex are skipped,
// as the one-by-one scan did. Any Redis error fails the whole load: the lookup
// must not match a less specific pattern because a more specific one could not
// be read.
func (c *client) loadPatterns(ctx context.Context, method string) (*patternSet, error) {
	ids, err := c.redisClient.LRange(ctx, patternsKeyPrefix+method, 0, -1).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get patterns for method %s: %w", method, err)
	}

	set := newPatternSet(len(ids))
	if len(ids) == 0 {
		log.Printf("[MAPPING] Loaded patterns for method %q: none listed", method)
		return set, nil
	}

	rows, err := c.redisClient.HMGet(ctx, mappingsKey, ids...).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get mappings for method %s: %w", method, err)
	}

	var skipped []string
	for i, row := range rows {
		if i >= len(ids) {
			break
		}
		data, ok := row.(string)
		if !ok {
			skipped = append(skipped, ids[i])
			continue
		}
		var redisMapping RedisMapping
		if err := json.Unmarshal([]byte(data), &redisMapping); err != nil {
			skipped = append(skipped, ids[i])
			continue
		}
		re, err := regexp.Compile(redisMapping.PathPattern)
		if err != nil {
			skipped = append(skipped, ids[i])
			continue
		}
		set.patterns = append(set.patterns, compiledPattern{id: ids[i], mapping: redisMapping, re: re})
	}

	// One line per load, not per pattern: the ids of the first skipped mappings
	// (missing, unreadable or with an invalid regex) are enough to find them.
	skippedLog := skipped
	if len(skippedLog) > maxSkippedLogged {
		skippedLog = skippedLog[:maxSkippedLogged]
	}
	log.Printf("[MAPPING] Loaded patterns for method %q: %d usable of %d listed (%d skipped, mapping ids %v)",
		method, len(set.patterns), len(ids), len(skipped), skippedLog)
	return set, nil
}

// mockGetAction provides mock responses for testing
func (c *client) mockGetAction(path, method string) (string, *Mapping, error) {
	// Mock logic based on common patterns
	var action string

	switch {
	case method == "GET" && path == "/health":
		action = "health:check"
	case method == "GET":
		action = "api:read"
	case method == "POST":
		action = "api:create"
	case method == "PUT" || method == "PATCH":
		action = "api:update"
	case method == "DELETE":
		action = "api:delete"
	default:
		action = "api:call"
	}

	mapping := &Mapping{
		Action: action,
		Path:   path,
		Method: method,
		Attributes: map[string]interface{}{
			"mock": true,
		},
	}

	return action, mapping, nil
}
