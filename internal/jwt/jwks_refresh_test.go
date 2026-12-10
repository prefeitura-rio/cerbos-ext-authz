package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testMinRefresh = 10 * time.Second
	testCacheTTL   = time.Hour
	testGraceTTL   = 24 * time.Hour
)

// fakeClock is a manually advanced clock for the parser's JWKS cache.
type fakeClock struct {
	mu  sync.Mutex
	cur time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{cur: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cur = c.cur.Add(d)
}

// countingJWKS is a JWKS endpoint that counts the fetches it serves.
type countingJWKS struct {
	srv     *httptest.Server
	fetches atomic.Int64

	mu    sync.Mutex
	keys  map[string]*rsa.PublicKey
	delay time.Duration
	fail  bool
}

func newCountingJWKS(t *testing.T, keys map[string]*rsa.PublicKey) *countingJWKS {
	t.Helper()
	j := &countingJWKS{keys: keys}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		j.fetches.Add(1)
		j.mu.Lock()
		delay, fail := j.delay, j.fail
		set := JWKS{}
		for kid, pub := range j.keys {
			set.Keys = append(set.Keys, JWK{
				Kid: kid,
				Kty: "RSA",
				Alg: "RS256",
				Use: "sig",
				N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			})
		}
		j.mu.Unlock()
		time.Sleep(delay)
		if fail {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *countingJWKS) publish(kid string, pub *rsa.PublicKey) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys[kid] = pub
}

func (j *countingJWKS) setFail(fail bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.fail = fail
}

func (j *countingJWKS) setDelay(d time.Duration) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.delay = d
}

func (j *countingJWKS) count() int64 { return j.fetches.Load() }

func newTestParser(t *testing.T, endpoint string, clock *fakeClock) *parser {
	t.Helper()
	p, ok := NewParser(&Config{
		JWKSEndpoint:       endpoint,
		ExpectedIssuer:     testIssuer,
		Timeout:            2 * time.Second,
		CacheTTL:           testCacheTTL,
		GraceTTL:           testGraceTTL,
		MinRefreshInterval: testMinRefresh,
	}).(*parser)
	if !ok {
		t.Fatal("NewParser did not return the JWKS parser")
	}
	p.now = clock.Now
	return p
}

func newTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func signTestToken(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub":                testSub,
		"preferred_username": testUsername,
		"iss":                testIssuer,
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = kid
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

// forgedToken carries a kid the JWKS does not publish and a signature nobody can verify.
func forgedToken(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	return signTestToken(t, key, kid)
}

func requireKidNotFound(t *testing.T, err error, kid string) {
	t.Helper()
	if err == nil {
		t.Fatalf("token with unknown kid %q was accepted", kid)
	}
	if !strings.Contains(err.Error(), "not found in JWKS") {
		t.Fatalf("want a 'not found in JWKS' error for kid %q, got: %v", kid, err)
	}
}

func TestUnknownKidWithEmptyCacheFetchesOnce(t *testing.T) {
	published := newTestKey(t)
	attacker := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	p := newTestParser(t, jwks.srv.URL, newFakeClock())

	for i := 0; i < 20; i++ {
		kid := fmt.Sprintf("forged-%d", i)
		_, err := p.ParseToken(forgedToken(t, attacker, kid))
		requireKidNotFound(t, err, kid)
	}

	if got := jwks.count(); got != 1 {
		t.Fatalf("20 sequential tokens with unknown kids caused %d JWKS fetches, want 1", got)
	}
}

func TestUnknownKidInsideTheWindowNeverFetches(t *testing.T) {
	published := newTestKey(t)
	attacker := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
		t.Fatalf("published kid rejected: %v", err)
	}
	if got := jwks.count(); got != 1 {
		t.Fatalf("priming the cache took %d fetches, want 1", got)
	}

	for i := 0; i < 20; i++ {
		clock.Advance(testMinRefresh / 40) // 20 requests span half of the window
		kid := fmt.Sprintf("forged-%d", i)
		_, err := p.ParseToken(forgedToken(t, attacker, kid))
		requireKidNotFound(t, err, kid)
	}

	if got := jwks.count(); got != 1 {
		t.Fatalf("unknown kids inside the window caused %d extra JWKS fetches, want 0", got-1)
	}
}

func TestConcurrentUnknownKidsShareOneFetch(t *testing.T) {
	published := newTestKey(t)
	attacker := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	jwks.setDelay(50 * time.Millisecond)
	p := newTestParser(t, jwks.srv.URL, newFakeClock())

	const n = 50
	tokens := make([]string, n)
	for i := range tokens {
		tokens[i] = forgedToken(t, attacker, fmt.Sprintf("forged-%d", i))
	}

	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = p.ParseToken(tokens[i])
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		requireKidNotFound(t, err, fmt.Sprintf("forged-%d", i))
	}
	if got := jwks.count(); got != 1 {
		t.Fatalf("%d concurrent tokens with unknown kids caused %d JWKS fetches, want 1", n, got)
	}
}

func TestKidPublishedAfterTheWindowIsAcceptedOnTheFirstAllowedFetch(t *testing.T) {
	oldKey := newTestKey(t)
	newKey := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{"kid-old": &oldKey.PublicKey})
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	if _, err := p.ParseToken(signTestToken(t, oldKey, "kid-old")); err != nil {
		t.Fatalf("old kid rejected: %v", err)
	}

	// The identity provider rotates: the new kid is published right after our fetch.
	jwks.publish("kid-new", &newKey.PublicKey)
	newToken := signTestToken(t, newKey, "kid-new")

	clock.Advance(testMinRefresh - time.Second)
	_, err := p.ParseToken(newToken)
	requireKidNotFound(t, err, "kid-new")
	if got := jwks.count(); got != 1 {
		t.Fatalf("rotated kid inside the window fetched the JWKS (%d fetches), want 1 in total", got)
	}

	clock.Advance(2 * time.Second) // window over
	if _, err := p.ParseToken(newToken); err != nil {
		t.Fatalf("rotated kid rejected on the first allowed fetch: %v", err)
	}
	if got := jwks.count(); got != 2 {
		t.Fatalf("rotated kid took %d fetches in total, want 2", got)
	}

	// Both kids are cached now: no more fetches.
	for i := 0; i < 5; i++ {
		if _, err := p.ParseToken(newToken); err != nil {
			t.Fatalf("rotated kid rejected from the cache: %v", err)
		}
		if _, err := p.ParseToken(signTestToken(t, oldKey, "kid-old")); err != nil {
			t.Fatalf("old kid rejected from the cache: %v", err)
		}
	}
	if got := jwks.count(); got != 2 {
		t.Fatalf("cached kids caused %d extra fetches, want 0", got-2)
	}
}

func TestUnknownKidAfterTheWindowFetchesAgainButOnlyOnce(t *testing.T) {
	published := newTestKey(t)
	attacker := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
		t.Fatalf("published kid rejected: %v", err)
	}

	for round := 1; round <= 3; round++ {
		clock.Advance(testMinRefresh)
		for i := 0; i < 10; i++ {
			kid := fmt.Sprintf("forged-%d-%d", round, i)
			_, err := p.ParseToken(forgedToken(t, attacker, kid))
			requireKidNotFound(t, err, kid)
		}
		if got, want := jwks.count(), int64(1+round); got != want {
			t.Fatalf("after window %d: %d fetches in total, want %d (one per window)", round, got, want)
		}
	}
}

func TestKnownKidNeverFetchesInsideTheCacheTTL(t *testing.T) {
	published := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	for i := 0; i < 20; i++ {
		clock.Advance(time.Minute)
		if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
			t.Fatalf("published kid rejected: %v", err)
		}
	}
	if got := jwks.count(); got != 1 {
		t.Fatalf("20 tokens with the published kid caused %d fetches, want 1 (the first one)", got)
	}
}

func TestFailedFetchKeepsUsingTheStaleKeyWithinTheGrace(t *testing.T) {
	published := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
		t.Fatalf("published kid rejected: %v", err)
	}

	// The cache goes stale and the identity provider is down.
	jwks.setFail(true)
	clock.Advance(testCacheTTL + time.Minute)

	for i := 0; i < 20; i++ {
		if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
			t.Fatalf("stale key not used within the grace period (request %d): %v", i, err)
		}
	}
	if got := jwks.count(); got != 2 {
		t.Fatalf("20 requests on a stale cache with the JWKS down caused %d fetches, want 2 (priming + one retry)", got)
	}

	// Next window: one new attempt, and the identity provider is back.
	jwks.setFail(false)
	clock.Advance(testMinRefresh)
	if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
		t.Fatalf("published kid rejected after the identity provider came back: %v", err)
	}
	if got := jwks.count(); got != 3 {
		t.Fatalf("recovery took %d fetches in total, want 3", got)
	}
	for i := 0; i < 5; i++ {
		if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
			t.Fatalf("published kid rejected from the refreshed cache: %v", err)
		}
	}
	if got := jwks.count(); got != 3 {
		t.Fatalf("refreshed cache caused %d extra fetches, want 0", got-3)
	}
}

func TestFailedFetchBeyondTheGraceRejectsTheStaleKey(t *testing.T) {
	published := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
		t.Fatalf("published kid rejected: %v", err)
	}

	jwks.setFail(true)
	clock.Advance(testGraceTTL + time.Minute)

	for i := 0; i < 5; i++ {
		_, err := p.ParseToken(signTestToken(t, published, testKid))
		if err == nil || !strings.Contains(err.Error(), "beyond grace period") {
			t.Fatalf("want a 'beyond grace period' error, got: %v", err)
		}
	}
	if got := jwks.count(); got != 2 {
		t.Fatalf("requests beyond the grace caused %d fetches, want 2 (priming + one retry)", got)
	}
}

func TestFailedFetchOnAnEmptyCacheIsThrottledToo(t *testing.T) {
	published := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	jwks.setFail(true)
	clock := newFakeClock()
	p := newTestParser(t, jwks.srv.URL, clock)

	for i := 0; i < 20; i++ {
		_, err := p.ParseToken(signTestToken(t, published, testKid))
		if err == nil || !strings.Contains(err.Error(), "failed to fetch JWKS") {
			t.Fatalf("want a 'failed to fetch JWKS' error, got: %v", err)
		}
	}
	if got := jwks.count(); got != 1 {
		t.Fatalf("20 requests with the JWKS down and an empty cache caused %d fetches, want 1", got)
	}

	jwks.setFail(false)
	clock.Advance(testMinRefresh)
	if _, err := p.ParseToken(signTestToken(t, published, testKid)); err != nil {
		t.Fatalf("published kid rejected after the identity provider came back: %v", err)
	}
	if got := jwks.count(); got != 2 {
		t.Fatalf("recovery took %d fetches in total, want 2", got)
	}
}

func TestDefaultMinRefreshIntervalApplies(t *testing.T) {
	p, ok := NewParser(&Config{JWKSEndpoint: "http://jwks.invalid"}).(*parser)
	if !ok {
		t.Fatal("NewParser did not return the JWKS parser")
	}
	if p.config.MinRefreshInterval != 10*time.Second {
		t.Fatalf("default MinRefreshInterval = %s, want 10s", p.config.MinRefreshInterval)
	}
}

func TestRefreshIsSkippedWhenTheCacheWasRefreshedAfterTheRequestReadIt(t *testing.T) {
	published := newTestKey(t)
	jwks := newCountingJWKS(t, map[string]*rsa.PublicKey{testKid: &published.PublicKey})
	p := newTestParser(t, jwks.srv.URL, newFakeClock())

	// Another request fetches the JWKS while this one, which read the empty
	// cache (zero time) and missed its kid, is on its way to the refresh.
	if err := p.refreshJWKS(time.Time{}); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if err := p.refreshJWKS(time.Time{}); err != nil {
		t.Fatalf("refresh of a request that read the cache before it was refreshed must reuse it, got: %v", err)
	}
	if got := jwks.count(); got != 1 {
		t.Fatalf("%d fetches, want 1", got)
	}

	// A request that already saw the refreshed cache and still misses is throttled.
	p.jwksCache.mu.RLock()
	seen := p.jwksCache.lastFetch
	p.jwksCache.mu.RUnlock()
	if err := p.refreshJWKS(seen); err != errRefreshThrottled {
		t.Fatalf("want errRefreshThrottled, got: %v", err)
	}
	if got := jwks.count(); got != 1 {
		t.Fatalf("%d fetches, want 1", got)
	}
}
