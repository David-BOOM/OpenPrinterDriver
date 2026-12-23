package ipp

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// RFC 3995 / RFC 3996 subscription bounds to prevent local subscription DoS.
const (
	MaxSubscriptionsPerPrinter     = 64
	MaxQueuedEventsPerSubscription = 128
	DefaultLeaseDuration           = 3600  // seconds
	MaxLeaseDuration               = 86400 // seconds
)

// Notification store errors.
var (
	ErrTooManySubscriptions = errors.New("ipp: subscription limit reached for printer")
	ErrSubscriptionNotFound = errors.New("ipp: subscription not found")
)

// Event represents an RFC 3995 notification event delivered via Get-Notifications.
type Event struct {
	SubscriptionID      int
	SequenceNumber      int
	EventName           string // e.g. "printer-state-changed", "job-state-changed"
	PrinterURI          string
	PrinterName         string
	PrinterState        int
	PrinterStateReasons []string
	JobID               int
	JobState            int
	JobStateReasons     []string
	Timestamp           time.Time
}

// Subscription tracks a single RFC 3996 ippget pull subscription on a local queue.
type Subscription struct {
	ID            int
	PrinterSlug   string
	Events        []string
	LeaseDuration int
	ExpiresAt     time.Time
	NextSequence  int
	Queue         []Event
}

// SubscriptionStore manages bounded, lease-expiring RFC 3995/3996 pull subscriptions.
type SubscriptionStore struct {
	mu     sync.Mutex
	nextID int
	byID   map[int]*Subscription
	now    func() time.Time
}

// NewSubscriptionStore constructs an empty SubscriptionStore.
func NewSubscriptionStore() *SubscriptionStore {
	return &SubscriptionStore{
		nextID: 1,
		byID:   make(map[int]*Subscription),
		now:    time.Now,
	}
}

// Create registers a new pull subscription for printerSlug, enforcing lease bounds
// and the hard MaxSubscriptionsPerPrinter (64) cap after pruning expired leases.
func (s *SubscriptionStore) Create(printerSlug string, events []string, leaseSec int) (*Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	count := 0
	for _, sub := range s.byID {
		if sub.PrinterSlug == printerSlug {
			count++
		}
	}
	if count >= MaxSubscriptionsPerPrinter {
		return nil, ErrTooManySubscriptions
	}

	if leaseSec <= 0 {
		leaseSec = DefaultLeaseDuration
	} else if leaseSec > MaxLeaseDuration {
		leaseSec = MaxLeaseDuration
	}

	cleanEvents := make([]string, 0, len(events))
	for _, ev := range events {
		ev = strings.ToLower(strings.TrimSpace(ev))
		if ev != "" && !slices.Contains(cleanEvents, ev) {
			cleanEvents = append(cleanEvents, ev)
		}
	}
	if len(cleanEvents) == 0 {
		cleanEvents = []string{"printer-state-changed", "job-state-changed"}
	}

	id := s.nextID
	s.nextID++
	sub := &Subscription{
		ID:            id,
		PrinterSlug:   printerSlug,
		Events:        cleanEvents,
		LeaseDuration: leaseSec,
		ExpiresAt:     now.Add(time.Duration(leaseSec) * time.Second),
		NextSequence:  1,
	}
	s.byID[id] = sub
	cp := *sub
	cp.Events = append([]string(nil), sub.Events...)
	return &cp, nil
}

// Publish fans out ev to all active matching subscriptions on printerSlug.
func (s *SubscriptionStore) Publish(printerSlug string, ev Event) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	evName := strings.ToLower(strings.TrimSpace(ev.EventName))

	for _, sub := range s.byID {
		if sub.PrinterSlug != printerSlug || !matchesEvent(sub.Events, evName) {
			continue
		}
		item := ev
		item.SubscriptionID = sub.ID
		item.SequenceNumber = sub.NextSequence
		item.PrinterStateReasons = append([]string(nil), ev.PrinterStateReasons...)
		item.JobStateReasons = append([]string(nil), ev.JobStateReasons...)
		sub.NextSequence++

		if len(sub.Queue) >= MaxQueuedEventsPerSubscription {
			// Drop oldest event to stay strictly bounded.
			copy(sub.Queue, sub.Queue[1:])
			sub.Queue[len(sub.Queue)-1] = item
		} else {
			sub.Queue = append(sub.Queue, item)
		}
	}
}

// GetNotifications returns queued events for the specified subscription IDs on
// printerSlug whose SequenceNumber >= corresponding minSeq (1 if omitted).
func (s *SubscriptionStore) GetNotifications(printerSlug string, subIDs []int, minSeqs []int) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	var out []Event
	foundAny := false
	seen := make(map[int]struct{}, min(len(subIDs), MaxSubscriptionsPerPrinter))
	for i, id := range subIDs {
		sub, ok := s.byID[id]
		if !ok || sub.PrinterSlug != printerSlug {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		foundAny = true
		minSeq := 1
		if i < len(minSeqs) && minSeqs[i] > 0 {
			minSeq = minSeqs[i]
		}
		for _, ev := range sub.Queue {
			if ev.SequenceNumber >= minSeq {
				out = append(out, ev)
			}
		}
	}
	if !foundAny && len(subIDs) > 0 {
		return nil, ErrSubscriptionNotFound
	}
	return out, nil
}

// Cancel deletes a subscription by ID for printerSlug.
func (s *SubscriptionStore) Cancel(printerSlug string, subID int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(s.now())
	sub, ok := s.byID[subID]
	if !ok || sub.PrinterSlug != printerSlug {
		return ErrSubscriptionNotFound
	}
	delete(s.byID, subID)
	return nil
}

// PurgeExpired removes all expired subscriptions.
func (s *SubscriptionStore) PurgeExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.purgeExpiredLocked(s.now())
}

// Count returns the number of active non-expired subscriptions for printerSlug.
func (s *SubscriptionStore) Count(printerSlug string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked(s.now())
	n := 0
	for _, sub := range s.byID {
		if sub.PrinterSlug == printerSlug {
			n++
		}
	}
	return n
}

func (s *SubscriptionStore) purgeExpiredLocked(now time.Time) int {
	removed := 0
	for id, sub := range s.byID {
		if !now.Before(sub.ExpiresAt) {
			delete(s.byID, id)
			removed++
		}
	}
	return removed
}

func matchesEvent(subEvents []string, eventName string) bool {
	for _, e := range subEvents {
		if e == "all" || e == eventName {
			return true
		}
		if e == "printer-changed" && strings.HasPrefix(eventName, "printer-") {
			return true
		}
		if e == "job-changed" && strings.HasPrefix(eventName, "job-") {
			return true
		}
	}
	return false
}
