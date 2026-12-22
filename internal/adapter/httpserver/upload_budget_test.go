package httpserver

import (
	"testing"
	"testing/synctest"
	"time"
)

const gib = 1024 * 1024 * 1024

// budgetAt is a budget whose clock the test moves.
func budgetAt(size int64, now *time.Time) *uploadBudget {
	return slowBudgetAt(size, size, now)
}

// slowBudgetAt is one that refills at a rate of its own.
func slowBudgetAt(size, perHour int64, now *time.Time) *uploadBudget {
	b := newUploadBudget(size, perHour)
	b.now = func() time.Time { return *now }
	return b
}

func TestUploadBudgetAllowsItsSizeThenRefuses(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	b := budgetAt(4*gib, &now)

	for i := range 4 {
		if _, _, ok := b.reserve("198.51.100.7", gib); !ok {
			t.Fatalf("upload %d of 1 GiB refused within a 4 GiB budget", i+1)
		}
	}
	_, wait, ok := b.reserve("198.51.100.7", gib)
	if ok {
		t.Fatal("a fifth 1 GiB upload within the hour was allowed")
	}
	// 1 GiB of a 4 GiB hour comes back in a quarter of an hour.
	if wait < 14*time.Minute || wait > 16*time.Minute {
		t.Errorf("wait = %v, want about 15 minutes", wait)
	}
	if _, _, ok := b.reserve("203.0.113.9", gib); !ok {
		t.Error("another address shares the first one's budget")
	}
}

func TestUploadBudgetRefillsOverTime(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	b := budgetAt(4*gib, &now)
	if _, _, ok := b.reserve("198.51.100.7", 4*gib); !ok {
		t.Fatal("the whole budget at once was refused")
	}
	now = now.Add(14 * time.Minute)
	if _, _, ok := b.reserve("198.51.100.7", gib); ok {
		t.Error("1 GiB allowed after 14 minutes; it takes 15 to come back")
	}
	now = now.Add(2 * time.Minute)
	if _, _, ok := b.reserve("198.51.100.7", gib); !ok {
		t.Error("1 GiB refused after 16 minutes")
	}
}

// What an address may keep up is less than what it may share at once, so
// that one address cannot fill the storage cap within the week a secret can
// live: 4 GiB, then 1 GiB an hour, is under 175 GiB a week.
func TestUploadBudgetRefillsSlowerThanItEmpties(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	b := slowBudgetAt(4*gib, gib, &now)
	uploads := 0
	for end := now.Add(7 * 24 * time.Hour); now.Before(end); now = now.Add(time.Minute) {
		for {
			if _, _, ok := b.reserve("198.51.100.7", gib); !ok {
				break
			}
			uploads++
		}
	}
	if uploads < 165 || uploads > 175 {
		t.Errorf("one address uploaded %d GiB in a week, want about 171", uploads)
	}
	if _, wait, ok := b.reserve("198.51.100.7", 4*gib); ok || wait > 4*time.Hour {
		t.Errorf("wait for the whole budget = %v, ok = %v; want at most four hours", wait, ok)
	}
}

func TestUploadBudgetReleaseGivesTheBytesBack(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	b := budgetAt(4*gib, &now)
	release, _, ok := b.reserve("198.51.100.7", 4*gib)
	if !ok {
		t.Fatal("the whole budget at once was refused")
	}
	release()
	if _, _, ok := b.reserve("198.51.100.7", 4*gib); !ok {
		t.Error("the budget a failed start gave back is not there")
	}
}

func TestUploadBudgetRefusesMoreThanItEverHolds(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	b := budgetAt(gib, &now)
	if _, _, ok := b.reserve("198.51.100.7", gib+1); ok {
		t.Error("more than the whole budget was allowed")
	}
}

// An address is forgotten once its budget is full again, without waiting for
// anyone's next upload.
func TestUploadBudgetForgetsAddressesWithAFullBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newUploadBudget(4*gib, gib)
		knows := func(address string) bool {
			synctest.Wait()
			b.mu.Lock()
			defer b.mu.Unlock()
			_, found := b.buckets[address]
			return found
		}
		b.reserve("198.51.100.7", gib)  // back within the hour
		b.reserve("203.0.113.9", 4*gib) // back in four

		time.Sleep(59 * time.Minute)
		if !knows("198.51.100.7") {
			t.Error("an address still using its budget was forgotten")
		}
		time.Sleep(12 * time.Minute)
		if knows("198.51.100.7") {
			t.Error("an address with a full budget is still remembered")
		}
		if !knows("203.0.113.9") {
			t.Error("an address still using its budget was forgotten")
		}
		time.Sleep(3 * time.Hour)
		if knows("203.0.113.9") {
			t.Error("the whole budget is back and the address still remembered")
		}
	})
}

func TestUploadBudgetNilAllowsEverything(t *testing.T) {
	var b *uploadBudget
	if b != newUploadBudget(0, 0) {
		t.Fatal("a budget of 0 is not off")
	}
	release, _, ok := b.reserve("198.51.100.7", 100*gib)
	if !ok {
		t.Fatal("no budget refused an upload")
	}
	release()
}

func TestRetryAfterSeconds(t *testing.T) {
	for wait, want := range map[time.Duration]int{0: 1, time.Millisecond: 1, time.Second: 1, 1500 * time.Millisecond: 2, 15 * time.Minute: 900} {
		if got := retryAfterSeconds(wait); got != want {
			t.Errorf("retryAfterSeconds(%v) = %d, want %d", wait, got, want)
		}
	}
}
