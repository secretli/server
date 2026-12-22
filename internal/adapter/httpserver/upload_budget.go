package httpserver

import (
	"math"
	"sync"
	"time"
)

// uploadBudgetSweepEvery is how often addresses whose budget is full again
// are forgotten.
const uploadBudgetSweepEvery = 10 * time.Minute

// uploadBudget limits how many bytes one client address may declare for new
// uploads. A secret's declared size counts against the storage cap from the
// start of its upload, before anything arrives, so without it a few addresses
// could reserve the whole cap with uploads that never send a byte.
//
// Each address has a bucket that holds size bytes and refills at perHour an
// hour. The first is what a visitor may share at once, the second what an
// address may keep up: over the week a secret can live, it bounds how much of
// the cap one address can hold. Starting an upload takes its declared size; a
// start that fails gives it back. Like the rate limits, it lives in memory
// only and per server instance, and an address whose bucket is full again is
// forgotten, also when no other upload comes: nothing about it is kept that
// the next request wouldn't rebuild.
type uploadBudget struct {
	size    int64
	perHour int64
	now     func() time.Time

	mu       sync.Mutex
	buckets  map[string]*budgetBucket
	sweeping bool // a sweep is due
}

// budgetBucket is the bytes an address has left, as of last.
type budgetBucket struct {
	left float64
	last time.Time
}

// newUploadBudget returns a budget of size bytes per address that refills at
// perHour bytes an hour, or nil, which allows everything, when size is 0 or
// less.
func newUploadBudget(size, perHour int64) *uploadBudget {
	if size <= 0 {
		return nil
	}
	return &uploadBudget{size: size, perHour: perHour, now: time.Now, buckets: map[string]*budgetBucket{}}
}

// reserve takes n bytes from the address's budget. When it allows them, it
// returns a function that gives them back. When it refuses, it returns how
// long until n bytes would be there.
func (b *uploadBudget) reserve(address string, n int64) (release func(), wait time.Duration, ok bool) {
	if b == nil {
		return func() {}, 0, true
	}
	if n > b.size {
		// More than the bucket ever holds: no wait would help.
		return nil, time.Hour, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.sweepLater()
	bucket, found := b.buckets[address]
	if !found {
		bucket = &budgetBucket{left: float64(b.size), last: now}
		b.buckets[address] = bucket
	}
	b.refill(bucket, now)
	if bucket.left < float64(n) {
		return nil, b.timeFor(float64(n) - bucket.left), false
	}
	bucket.left -= float64(n)
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.refill(bucket, b.now())
		bucket.left = min(float64(b.size), bucket.left+float64(n))
	}, 0, true
}

// refill adds what came back since the bucket was last looked at.
func (b *uploadBudget) refill(bucket *budgetBucket, now time.Time) {
	if elapsed := now.Sub(bucket.last); elapsed > 0 {
		bucket.left = min(float64(b.size), bucket.left+float64(b.perHour)*elapsed.Hours())
		bucket.last = now
	}
}

// timeFor is how long it takes the budget to give back bytes.
func (b *uploadBudget) timeFor(bytes float64) time.Duration {
	return time.Duration(bytes / float64(b.perHour) * float64(time.Hour))
}

// sweepLater has a sweep run in a while, unless one is due already. The
// caller holds the lock.
func (b *uploadBudget) sweepLater() {
	if !b.sweeping {
		b.sweeping = true
		time.AfterFunc(uploadBudgetSweepEvery, b.sweep)
	}
}

// sweep forgets the addresses whose bucket is full again, and comes back for
// the others.
func (b *uploadBudget) sweep() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for address, bucket := range b.buckets {
		b.refill(bucket, now)
		if bucket.left >= float64(b.size) {
			delete(b.buckets, address)
		}
	}
	b.sweeping = false
	if len(b.buckets) > 0 {
		b.sweepLater()
	}
}

// retryAfterSeconds is a wait as a Retry-After value: whole seconds, rounded
// up, at least 1.
func retryAfterSeconds(wait time.Duration) int {
	return max(1, int(math.Ceil(wait.Seconds())))
}
