package mapping

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// testClock is a clock the tests move by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Unix(1_800_000_000, 0)} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func mappingJSON(id int, method, pattern, action string) string {
	return fmt.Sprintf(`{"id":%d,"method":%q,"path_pattern":%q,"action_id":%d,"action_name":%q}`, id, method, pattern, id, action)
}

// fakeWithPatterns is a Redis holding n GET patterns (^/svc-<i>/items/[0-9]+$ ->
// svc-<i>:read, ordered by id) and nothing else.
func fakeWithPatterns(n int) *fakeRedis {
	f := &fakeRedis{
		strings: map[string]string{},
		lists:   map[string][]string{},
		hashes:  map[string]map[string]string{"heimdall:mappings:all": {}},
	}
	for i := 1; i <= n; i++ {
		id := fmt.Sprint(i)
		f.lists["heimdall:mappings:patterns:GET"] = append(f.lists["heimdall:mappings:patterns:GET"], id)
		f.hashes["heimdall:mappings:all"][id] = mappingJSON(i, "GET", fmt.Sprintf("^/svc-%d/items/[0-9]+$", i), fmt.Sprintf("svc-%d:read", i))
	}
	return f
}

// addPattern appends a mapping to the GET list of the fake, as Heimdall would.
func (f *fakeRedis) addPattern(id int, pattern, action string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fmt.Sprint(id)
	f.lists["heimdall:mappings:patterns:GET"] = append(f.lists["heimdall:mappings:patterns:GET"], key)
	f.hashes["heimdall:mappings:all"][key] = mappingJSON(id, "GET", pattern, action)
}

func newTestClient(t *testing.T, fake *fakeRedis, cfg Config) (*client, *testClock) {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: fake.serve(t), Protocol: 2, DisableIdentity: true, MaxRetries: -1, ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = rdb.Close() })
	c := newClientWithRedis(&cfg, rdb)
	clock := newTestClock()
	c.patterns.now = clock.Now
	return c, clock
}

func captureMappingLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

func logLines(buf *bytes.Buffer) int {
	text := strings.TrimSpace(buf.String())
	if text == "" {
		return 0
	}
	return strings.Count(text, "\n") + 1
}

func TestCacheMissCostsTheSameRedisCommandsWhateverTheNumberOfPatterns(t *testing.T) {
	var absentTotals, matchTotals []int
	for _, n := range []int{5, 150} {
		fake := fakeWithPatterns(n)
		c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})

		if _, _, err := c.GetAction(context.Background(), "/nothing/here", "GET"); err == nil {
			t.Fatalf("n=%d: a path without mapping must be an error", n)
		}
		counts := fake.commandCounts()
		if counts["HGET"] != 0 {
			t.Errorf("n=%d: the scan must not read the patterns one by one, got %d HGET", n, counts["HGET"])
		}
		absentTotals = append(absentTotals, fake.totalCommands())

		fake.resetCounts()
		c2, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})
		action, _, err := c2.GetAction(context.Background(), fmt.Sprintf("/svc-%d/items/42", n), "GET")
		if err != nil || action != fmt.Sprintf("svc-%d:read", n) {
			t.Fatalf("n=%d: GetAction = %q, %v; want the last pattern to match", n, action, err)
		}
		matchTotals = append(matchTotals, fake.totalCommands())
	}
	if absentTotals[0] != absentTotals[1] || absentTotals[0] > 3 {
		t.Errorf("a cache miss without mapping must cost a fixed number (<=3) of Redis commands, got %v for n=5,150", absentTotals)
	}
	if matchTotals[0] != matchTotals[1] || matchTotals[0] > 4 {
		t.Errorf("a cache miss with a match must cost a fixed number (<=4) of Redis commands, got %v for n=5,150", matchTotals)
	}
}

func TestAbsenceIsNotScannedAgainAndStillDenies(t *testing.T) {
	fake := fakeWithPatterns(150)
	c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})

	if _, _, err := c.GetAction(context.Background(), "/qa-inexistente-1", "GET"); err == nil {
		t.Fatal("a path without mapping must be denied")
	}
	fake.resetCounts()

	action, mapping, err := c.GetAction(context.Background(), "/qa-inexistente-1", "GET")
	if err == nil || action != "" || mapping != nil {
		t.Fatalf("the 2nd resolution = %q, %v, %v; want it to keep denying", action, mapping, err)
	}
	if !strings.Contains(err.Error(), "no mapping found") {
		t.Fatalf("the denial must stay a missing mapping, got %v", err)
	}
	if total := fake.totalCommands(); total != 0 {
		t.Errorf("the 2nd resolution of the same absent path must not touch Redis, got %v", fake.commandCounts())
	}

	// Another absent path reuses the patterns already in memory: only the
	// lookup key is read.
	if _, _, err := c.GetAction(context.Background(), "/qa-inexistente-2", "GET"); err == nil {
		t.Fatal("another path without mapping must be denied")
	}
	if counts := fake.commandCounts(); counts["LRANGE"] != 0 || counts["HMGET"] != 0 || counts["HGET"] != 0 || fake.totalCommands() != 1 {
		t.Errorf("a new absent path must cost only the lookup GET, got %v", counts)
	}
}

func TestAMappingCreatedLaterIsSeenWithinTheTTL(t *testing.T) {
	fake := fakeWithPatterns(3)
	c, clock := newTestClient(t, fake, Config{Timeout: 5 * time.Second, PatternsTTL: 30 * time.Second})
	path := "/created/later/9"

	if _, _, err := c.GetAction(context.Background(), path, "GET"); err == nil {
		t.Fatal("the path has no mapping yet and must be denied")
	}
	fake.addPattern(99, `^/created/later/[0-9]+$`, "later:read")

	clock.Advance(29 * time.Second)
	if _, _, err := c.GetAction(context.Background(), path, "GET"); err == nil {
		t.Fatal("inside the TTL the absence still holds")
	}

	clock.Advance(2 * time.Second)
	fake.resetCounts()
	action, _, err := c.GetAction(context.Background(), path, "GET")
	if err != nil || action != "later:read" {
		t.Fatalf("after the TTL GetAction = %q, %v; want later:read", action, err)
	}
	if counts := fake.commandCounts(); counts["LRANGE"] != 1 || counts["HMGET"] != 1 {
		t.Errorf("the reload must be one LRANGE and one HMGET, got %v", counts)
	}
}

func TestDefaultTTLIsThirtySeconds(t *testing.T) {
	fake := fakeWithPatterns(1)
	c, clock := newTestClient(t, fake, Config{Timeout: 5 * time.Second})
	if _, _, err := c.GetAction(context.Background(), "/x", "GET"); err == nil {
		t.Fatal("want a denial")
	}
	fake.resetCounts()
	clock.Advance(29 * time.Second)
	_, _, _ = c.GetAction(context.Background(), "/y", "GET")
	if fake.commandCounts()["LRANGE"] != 0 {
		t.Fatal("the patterns must be kept for 30 s by default")
	}
	clock.Advance(2 * time.Second)
	_, _, _ = c.GetAction(context.Background(), "/z", "GET")
	if fake.commandCounts()["LRANGE"] != 1 {
		t.Fatal("the patterns must be reloaded after 30 s by default")
	}
}

func TestSlowRedisDeniesWithinTheLookupBudgetAndIsNotRemembered(t *testing.T) {
	fake := fakeWithPatterns(10)
	fake.setDelay(600 * time.Millisecond)
	c, _ := newTestClient(t, fake, Config{Timeout: 100 * time.Millisecond})

	start := time.Now()
	_, _, err := c.GetAction(context.Background(), "/svc-3/items/7", "GET")
	if err == nil {
		t.Fatal("a timed out lookup must deny")
	}
	if elapsed := time.Since(start); elapsed > 450*time.Millisecond {
		t.Errorf("the lookup must give up at its own budget, took %v", elapsed)
	}
	if strings.Contains(err.Error(), "no mapping found") {
		t.Errorf("a timeout is not a missing mapping, got %v", err)
	}

	// The 100 ms budget is what the first resolution proves; what follows only
	// needs Redis to answer, so it gets a budget a loaded runner cannot spend.
	fake.setDelay(0)
	c.config.Timeout = 5 * time.Second
	action, _, err := c.GetAction(context.Background(), "/svc-3/items/7", "GET")
	if err != nil || action != "svc-3:read" {
		t.Fatalf("once Redis answers the path must resolve (the timeout is not cached), got %q, %v", action, err)
	}
	if _, _, err := c.GetAction(context.Background(), "/not-mapped", "GET"); err == nil || !strings.Contains(err.Error(), "no mapping found") {
		t.Fatalf("an absent path must report the missing mapping, got %v", err)
	}
}

// expiredContext is a context whose deadline has passed while its own timer has
// not marked it done yet: Err is nil and Done never closes. It is how the
// context of a lookup looks for an instant when a Redis socket deadline, taken
// from the same instant, fires first.
type expiredContext struct {
	context.Context
	deadline time.Time
}

func (c expiredContext) Deadline() (time.Time, bool) { return c.deadline, true }

func newExpiredContext() context.Context {
	return expiredContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
}

func TestTimeoutSeenBeforeTheContextIsDoneDeniesAndIsNotRemembered(t *testing.T) {
	fake := fakeWithPatterns(10)
	c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})

	_, _, err := c.getActionFromRedis(newExpiredContext(), "/svc-3/items/7", "GET")
	if err == nil {
		t.Fatal("a lookup past its deadline must deny")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the denial must say the budget ran out, got %v", err)
	}
	if strings.Contains(err.Error(), "no mapping found") {
		t.Errorf("a timeout is not a missing mapping, got %v", err)
	}

	action, _, err := c.GetAction(context.Background(), "/svc-3/items/7", "GET")
	if err != nil || action != "svc-3:read" {
		t.Fatalf("the next resolution must ask Redis again (the timeout is not remembered), got %q, %v", action, err)
	}
}

func TestPatternLoadTimedOutBeforeTheContextIsDoneIsNotRemembered(t *testing.T) {
	loads := 0
	cache := newPatternCache(time.Minute, func(ctx context.Context, method string) (*patternSet, error) {
		loads++
		if loads == 1 {
			return nil, errors.New("dial tcp 127.0.0.1:6379: i/o timeout")
		}
		return newPatternSet(0), nil
	})

	if _, err := cache.get(newExpiredContext(), "GET"); err == nil {
		t.Fatal("a load that timed out must fail")
	}
	if _, err := cache.get(context.Background(), "GET"); err != nil {
		t.Fatalf("the next request must load again, not receive the timeout of the previous one: %v", err)
	}
	if loads != 2 {
		t.Errorf("loads = %d, want 2", loads)
	}
}

func TestTheBudgetCoversTheWholeResolutionNotEachCommand(t *testing.T) {
	fake := fakeWithPatterns(10)
	fake.setDelay(45 * time.Millisecond) // GET + LRANGE + HMGET = 135 ms > 100 ms
	c, _ := newTestClient(t, fake, Config{Timeout: 100 * time.Millisecond})
	if _, _, err := c.GetAction(context.Background(), "/svc-3/items/7", "GET"); err == nil {
		t.Fatal("three commands of 45 ms must not fit a 100 ms budget")
	}
}

func TestTheCallerContextStillCancelsTheLookup(t *testing.T) {
	fake := fakeWithPatterns(2)
	c, _ := newTestClient(t, fake, Config{Timeout: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := c.GetAction(ctx, "/svc-1/items/1", "GET")
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled request must stop the lookup with its error, got %v", err)
	}
}

func TestPatternLoadFailureDeniesAndRetriesAfterABackoff(t *testing.T) {
	fake := fakeWithPatterns(4)
	fake.setFailure("HMGET", true)
	c, clock := newTestClient(t, fake, Config{Timeout: 5 * time.Second})

	for i := 0; i < 2; i++ {
		_, _, err := c.GetAction(context.Background(), "/svc-2/items/1", "GET")
		if err == nil || strings.Contains(err.Error(), "no mapping found") {
			t.Fatalf("attempt %d: a failed load must deny with its own error, got %v", i+1, err)
		}
	}
	if counts := fake.commandCounts(); counts["LRANGE"] != 1 || counts["HMGET"] != 1 {
		t.Errorf("a failed load must not be retried at once, got %v", counts)
	}

	fake.setFailure("HMGET", false)
	clock.Advance(2 * time.Second)
	action, _, err := c.GetAction(context.Background(), "/svc-2/items/1", "GET")
	if err != nil || action != "svc-2:read" {
		t.Fatalf("after the backoff the load must recover, got %q, %v", action, err)
	}
}

func TestInvalidAndMissingMappingsAreSkippedAndTheOrderIsKept(t *testing.T) {
	fake := &fakeRedis{
		strings: map[string]string{},
		lists:   map[string][]string{"heimdall:mappings:patterns:GET": {"1", "2", "3", "4", "5", "6"}},
		hashes: map[string]map[string]string{"heimdall:mappings:all": {
			"1": mappingJSON(1, "GET", "([", "broken:regex"),
			// "2" is listed but absent from the hash
			"3": `{not json`,
			"4": mappingJSON(4, "GET", `^/v1/things/special$`, "things:special"),
			"5": mappingJSON(5, "GET", `^/v1/things/[a-z]+$`, "things:any"),
			"6": mappingJSON(6, "GET", `^/v1/things/special$`, "things:never"),
		}},
	}
	c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})
	buf := captureMappingLogs(t)
	for path, want := range map[string]string{
		"/v1/things/special": "things:special", // the more specific pattern is listed first
		"/v1/things/other":   "things:any",
	} {
		action, _, err := c.GetAction(context.Background(), path, "GET")
		if err != nil || action != want {
			t.Errorf("GetAction(%s) = %q, %v; want %s", path, action, err, want)
		}
	}
	if _, _, err := c.GetAction(context.Background(), "/v1/other", "GET"); err == nil {
		t.Error("a path that matches no usable pattern must be denied")
	}
	if want := "3 usable of 6 listed (3 skipped, mapping ids [1 2 3])"; !strings.Contains(buf.String(), want) {
		t.Errorf("the load must say once which mappings it skipped (%q), got:\n%s", want, buf.String())
	}
	if n := strings.Count(buf.String(), "Loaded patterns"); n != 1 {
		t.Errorf("the patterns must be loaded once, the load line appeared %d times", n)
	}
}

func TestConcurrentColdResolutionsLoadThePatternsOnce(t *testing.T) {
	fake := fakeWithPatterns(50)
	fake.setDelay(10 * time.Millisecond)
	c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})

	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := fmt.Sprintf("/svc-%d/items/%d", i%50+1, i)
			want := fmt.Sprintf("svc-%d:read", i%50+1)
			if i%4 == 0 {
				path = fmt.Sprintf("/nothing/%d", i)
				want = ""
			}
			action, _, err := c.GetAction(context.Background(), path, "GET")
			if want == "" && err == nil {
				errs <- fmt.Errorf("%s must be denied", path)
			}
			if want != "" && (err != nil || action != want) {
				errs <- fmt.Errorf("%s = %q, %v; want %s", path, action, err, want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if counts := fake.commandCounts(); counts["LRANGE"] != 1 || counts["HMGET"] != 1 {
		t.Errorf("concurrent requests must share one load, got %v", counts)
	}
}

func TestTheScanLogsAtMostOneLineAndNeverTheCPF(t *testing.T) {
	var cold []int
	for _, n := range []int{5, 150} {
		fake := fakeWithPatterns(n)
		c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})
		buf := captureMappingLogs(t)

		absentCPFPath := "/v1/citizen/" + syntheticCPF + "/unmapped"
		if _, _, err := c.GetAction(context.Background(), absentCPFPath, "GET"); err == nil {
			t.Fatal("want a denial")
		}
		cold = append(cold, logLines(buf)) // the load line plus the resolution line

		// With the patterns in memory, a scan is a single line, in the three outcomes.
		for _, path := range []string{
			"/v1/citizen/" + syntheticCPF + "/other",         // absent
			fmt.Sprintf("/svc-%d/items/%s", n, syntheticCPF), // match
		} {
			buf.Reset()
			_, _, _ = c.GetAction(context.Background(), path, "GET")
			if lines := logLines(buf); lines != 1 {
				t.Errorf("n=%d: the scan of %q wrote %d lines, want 1:\n%s", n, "…", lines, buf.String())
			}
			if strings.Contains(buf.String(), syntheticCPF) {
				t.Errorf("n=%d: the scan leaks the CPF:\n%s", n, buf.String())
			}
		}
		buf.Reset()
		_, _, _ = c.GetAction(context.Background(), "/v1/citizen/"+syntheticCPF+"/other", "GET") // known absence
		if lines := logLines(buf); lines != 1 || strings.Contains(buf.String(), syntheticCPF) {
			t.Errorf("n=%d: a remembered absence must log one masked line, got:\n%s", n, buf.String())
		}
		if strings.Contains(buf.String(), "Testing") {
			t.Errorf("n=%d: the per-pattern lines are gone, got:\n%s", n, buf.String())
		}
	}
	if cold[0] != cold[1] || cold[0] > 2 {
		t.Errorf("the log volume of a cold resolution must not grow with the patterns (<=2 lines), got %v", cold)
	}
}

func TestHostilePathsAreDeniedWithoutGrowingMemory(t *testing.T) {
	fake := fakeWithPatterns(20)
	c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})

	for i := 0; i < maxNegativeEntries+100; i++ {
		_, _, _ = c.GetAction(context.Background(), fmt.Sprintf("/qa-inexistente-%d", i), "GET")
	}
	long := "/" + strings.Repeat("a", 1<<16)
	for i := 0; i < 2; i++ {
		if _, _, err := c.GetAction(context.Background(), long, "GET"); err == nil {
			t.Fatal("a huge path without mapping must be denied")
		}
	}
	for _, hostile := range []string{"", "/", "/../../etc/passwd", "/svc-1/items/1\n/svc-2", "/svc-1/items/" + strings.Repeat("9", 4096), "/%00", "/(?i)svc-1"} {
		if action, _, err := c.GetAction(context.Background(), hostile, "GET"); err == nil && !strings.HasPrefix(action, "svc-") {
			t.Errorf("hostile path %q resolved to %q", hostile, action)
		}
	}

	set, err := c.patterns.get(context.Background(), "GET")
	if err != nil {
		t.Fatal(err)
	}
	if n := set.absentCount(); n > maxNegativeEntries {
		t.Errorf("the remembered absences must stay bounded by %d, got %d", maxNegativeEntries, n)
	}
	if set.knownAbsent(long) {
		t.Error("a huge path must not be remembered")
	}
}

func TestUnusualMethodsAreBoundedAndStillResolved(t *testing.T) {
	fake := fakeWithPatterns(3)
	c, _ := newTestClient(t, fake, Config{Timeout: 5 * time.Second})
	for i := 0; i < maxCachedMethods+10; i++ {
		if _, _, err := c.GetAction(context.Background(), "/x", fmt.Sprintf("M%d", i)); err == nil {
			t.Fatal("a method without patterns must be denied")
		}
	}
	if n := c.patterns.methodCount(); n > maxCachedMethods {
		t.Errorf("the methods kept in memory must stay bounded by %d, got %d", maxCachedMethods, n)
	}
	// GET was never evicted by the noise because it came first, and a late
	// method still resolves (uncached) when the table is full.
	fake.mu.Lock()
	fake.lists["heimdall:mappings:patterns:PURGE"] = []string{"1"}
	fake.mu.Unlock()
	if _, _, err := c.GetAction(context.Background(), "/svc-1/items/1", "PURGE"); err != nil {
		t.Errorf("a method outside the table must still resolve, got %v", err)
	}
}

func TestMockModeDoesNotNeedRedis(t *testing.T) {
	c := NewClient(&Config{MockMode: true})
	action, _, err := c.GetAction(context.Background(), "/health", "GET")
	if err != nil || action != "health:check" {
		t.Fatalf("mock GetAction = %q, %v", action, err)
	}
}

func TestMissingRedisDenies(t *testing.T) {
	c := NewClient(&Config{})
	if _, _, err := c.GetAction(context.Background(), "/x", "GET"); err == nil {
		t.Fatal("without Redis the lookup must fail closed")
	}
}

func TestTheRedisClientHonorsTheDeadlineOfTheContext(t *testing.T) {
	options := failoverOptions(&Config{RedisSentinelHosts: " s1:26379, s2:26379 ", RedisSentinelService: "mymaster", RedisPassword: "x"})
	if !options.ContextTimeoutEnabled {
		t.Fatal("the budget of the lookup only holds if the client honors the context deadline")
	}
	if options.MasterName != "mymaster" || len(options.SentinelAddrs) != 2 || options.SentinelAddrs[0] != "s1:26379" || options.SentinelAddrs[1] != "s2:26379" {
		t.Fatalf("unexpected sentinel options: %+v", options)
	}
}
