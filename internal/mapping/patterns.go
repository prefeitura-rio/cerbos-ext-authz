package mapping

import (
	"context"
	"regexp"
	"sync"
	"time"
)

const (
	// defaultPatternsTTL is how long the patterns of a method stay in memory
	// before they are read from Redis again. A mapping created, changed or
	// removed in Heimdall takes at most this long to be seen by the pattern
	// scan (a path already resolved keeps its own lookup key in Redis).
	defaultPatternsTTL = 30 * time.Second

	// maxCachedMethods bounds the methods kept in memory: the method comes from
	// the request, so a caller must not be able to grow the table. A method
	// that does not fit is resolved without being kept (the same fixed number
	// of Redis commands).
	maxCachedMethods = 32

	// maxNegativeEntries and maxNegativePathLen bound the paths remembered as
	// having no mapping, for the same reason. A path that does not fit is
	// scanned again next time, which is a CPU-only scan of the patterns in
	// memory.
	maxNegativeEntries = 4096
	maxNegativePathLen = 512

	// loadRetryInterval is how long a failed load is not tried again, so that an
	// unhealthy Redis is not asked once per request.
	loadRetryInterval = time.Second
)

// budgetSpent reports whether the context of a resolution was cancelled or ran
// out of time. The Redis client takes the deadline of its sockets from the
// context, and the socket deadline can fire before the timer of the context has
// marked it done: for that instant a command fails with an i/o timeout while
// ctx.Err() is still nil. Comparing the deadline itself makes that timeout count
// as what it is, the end of the budget, not a failure of Redis.
func budgetSpent(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// budgetError is the error of a resolution that ran out of its budget: the one
// of the context when it is already set, otherwise the end of the deadline.
func budgetError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

// compiledPattern is one mapping of Redis with its regex compiled once.
type compiledPattern struct {
	id      string
	mapping RedisMapping
	re      *regexp.Regexp
}

// patternSet is a snapshot of the usable patterns of one method, in the order
// Heimdall lists them (most specific first), plus the paths found to have no
// mapping while the snapshot is current. The absences go away with the
// snapshot, so a new mapping is seen as soon as the patterns are reloaded.
type patternSet struct {
	patterns []compiledPattern
	loadedAt time.Time

	mu     sync.Mutex
	absent map[string]struct{}
}

func newPatternSet(capacity int) *patternSet {
	return &patternSet{patterns: make([]compiledPattern, 0, capacity), absent: map[string]struct{}{}}
}

// match returns the first pattern that matches the path, or nil.
func (s *patternSet) match(path string) *compiledPattern {
	for i := range s.patterns {
		if s.patterns[i].re.MatchString(path) {
			return &s.patterns[i]
		}
	}
	return nil
}

func (s *patternSet) knownAbsent(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.absent[path]
	return ok
}

// markAbsent remembers that no pattern matches the path, within the bounds.
func (s *patternSet) markAbsent(path string) {
	if len(path) > maxNegativePathLen {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.absent) >= maxNegativeEntries {
		return
	}
	s.absent[path] = struct{}{}
}

func (s *patternSet) absentCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.absent)
}

// methodPatterns holds the snapshot of one method and serializes its reloads.
type methodPatterns struct {
	sem chan struct{} // capacity 1: one reload at a time, and waiters can give up

	mu       sync.Mutex
	set      *patternSet
	failure  error
	failedAt time.Time
}

// current returns the snapshot when it is still fresh.
func (m *methodPatterns) current(now time.Time, ttl time.Duration) *patternSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.set != nil && now.Sub(m.set.loadedAt) < ttl {
		return m.set
	}
	return nil
}

// recentFailure returns the error of a load that failed less than
// loadRetryInterval ago.
func (m *methodPatterns) recentFailure(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failure != nil && now.Sub(m.failedAt) < loadRetryInterval {
		return m.failure
	}
	return nil
}

func (m *methodPatterns) record(set *patternSet, err error, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.failure, m.failedAt = err, now
		return
	}
	m.set, m.failure = set, nil
}

// idle reports whether nobody is loading and the snapshot is missing or stale.
func (m *methodPatterns) idle(now time.Time, ttl time.Duration) bool {
	if len(m.sem) != 0 {
		return false
	}
	return m.current(now, ttl) == nil
}

// patternCache keeps, per HTTP method, the compiled patterns of the mappings,
// so that resolving a path that is not in the lookup cache reads nothing from
// Redis while the snapshot is fresh, and reads it with a fixed number of
// commands (not one per pattern) when it is not. A failed or timed out load is
// never kept: the lookup returns the error and the request is denied.
type patternCache struct {
	ttl  time.Duration
	now  func() time.Time
	load func(ctx context.Context, method string) (*patternSet, error)

	mu      sync.Mutex
	methods map[string]*methodPatterns
}

func newPatternCache(ttl time.Duration, load func(ctx context.Context, method string) (*patternSet, error)) *patternCache {
	if ttl <= 0 {
		ttl = defaultPatternsTTL
	}
	return &patternCache{ttl: ttl, now: time.Now, load: load, methods: map[string]*methodPatterns{}}
}

// entry returns the holder of a method, or nil when the table is full.
func (p *patternCache) entry(method string) *methodPatterns {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m, ok := p.methods[method]; ok {
		return m
	}
	if len(p.methods) >= maxCachedMethods {
		now := p.now()
		for key, m := range p.methods {
			if m.idle(now, p.ttl) {
				delete(p.methods, key)
			}
		}
		if len(p.methods) >= maxCachedMethods {
			return nil
		}
	}
	m := &methodPatterns{sem: make(chan struct{}, 1)}
	p.methods[method] = m
	return m
}

func (p *patternCache) methodCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.methods)
}

// knownAbsent reports whether the current snapshot of the method already found
// no mapping for the path. It never touches Redis.
func (p *patternCache) knownAbsent(method, path string) bool {
	p.mu.Lock()
	m := p.methods[method]
	p.mu.Unlock()
	if m == nil {
		return false
	}
	set := m.current(p.now(), p.ttl)
	return set != nil && set.knownAbsent(path)
}

// loadNow reads the patterns from Redis and stamps the snapshot.
func (p *patternCache) loadNow(ctx context.Context, method string) (*patternSet, error) {
	set, err := p.load(ctx, method)
	if err != nil {
		return nil, err
	}
	set.loadedAt = p.now()
	return set, nil
}

// get returns the fresh snapshot of the method, loading it when needed. The
// load is shared: concurrent requests wait for the one in flight.
func (p *patternCache) get(ctx context.Context, method string) (*patternSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := p.entry(method)
	if m == nil {
		return p.loadNow(ctx, method)
	}
	if set := m.current(p.now(), p.ttl); set != nil {
		return set, nil
	}

	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-m.sem }()

	// Whoever held the semaphore before may have loaded it already.
	if set := m.current(p.now(), p.ttl); set != nil {
		return set, nil
	}
	if err := m.recentFailure(p.now()); err != nil {
		return nil, err
	}
	set, err := p.loadNow(ctx, method)
	if err != nil && budgetSpent(ctx) {
		// The caller gave up or ran out of budget: that says nothing about
		// the next request, so it is not remembered.
		return nil, err
	}
	m.record(set, err, p.now())
	return set, err
}
