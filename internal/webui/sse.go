package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSSEHeartbeat = 15 * time.Second
	sseClientBufSize    = 64
)

type sseClient struct {
	id uint64
	ch chan Event
}

// EventHub manages Server-Sent Events (SSE) subscriptions with a hard bounded
// client limit (MaxSSEClients), heartbeat pings, and an OnClientCountChange
// hook that drives Health Watchdog adaptive polling.
type EventHub struct {
	mu                  sync.Mutex
	clients             map[uint64]*sseClient
	maxClients          int
	heartbeat           time.Duration
	onClientCountChange func(int)
	nextID              atomic.Uint64
	closed              bool
}

// NewEventHub initializes a bounded EventHub.
func NewEventHub(maxClients int, heartbeat time.Duration, onCountChange func(int)) *EventHub {
	if maxClients <= 0 {
		maxClients = MaxSSEClients
	}
	if heartbeat <= 0 {
		heartbeat = defaultSSEHeartbeat
	}
	return &EventHub{
		clients:             make(map[uint64]*sseClient),
		maxClients:          maxClients,
		heartbeat:           heartbeat,
		onClientCountChange: onCountChange,
	}
}

// ClientCount returns the number of active SSE subscribers.
func (h *EventHub) ClientCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

// Close shuts down the hub and closes all active subscriber channels.
func (h *EventHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	hadClients := len(h.clients) > 0
	for id, c := range h.clients {
		close(c.ch)
		delete(h.clients, id)
	}
	cb := h.onClientCountChange
	h.mu.Unlock()

	if hadClients && cb != nil {
		cb(0)
	}
}

// Publish broadcasts ev to all active subscribers (HTTP SSE streams and
// in-process Subscribe callers) without blocking slow subscribers (oldest
// queued event is dropped for saturated clients).
func (h *EventHub) Publish(ev Event) {
	if ev.Type == "" {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	h.mu.Lock()
	if h.closed || len(h.clients) == 0 {
		h.mu.Unlock()
		return
	}
	for _, c := range h.clients {
		select {
		case c.ch <- ev:
		default:
			// Drop oldest queued message to keep live updates fresh without blocking.
			select {
			case <-c.ch:
			default:
			}
			select {
			case c.ch <- ev:
			default:
			}
		}
	}
	h.mu.Unlock()
}

// Subscribe registers an in-process subscriber receiving typed Events directly
// without HTTP or SSE framing overhead. Subscriptions count toward ClientCount
// and MaxSSEClients (driving Health Watchdog adaptive polling). If the hub is
// closed or at capacity, Subscribe returns a closed channel and a no-op cancel.
func (h *EventHub) Subscribe() (<-chan Event, func()) {
	client, ok := h.subscribe()
	if !ok {
		closedCh := make(chan Event)
		close(closedCh)
		return closedCh, func() {}
	}
	return client.ch, func() { h.unsubscribe(client.id) }
}

// PublishToast is a convenience wrapper for broadcasting a toast notification.
func (h *EventHub) PublishToast(level, title, message string) {
	h.Publish(Event{
		Type:      EventToast,
		Timestamp: time.Now().UTC(),
		Data: ToastPayload{
			Level:   level,
			Title:   title,
			Message: message,
		},
	})
}

func (h *EventHub) subscribe() (*sseClient, bool) {
	h.mu.Lock()
	if h.closed || len(h.clients) >= h.maxClients {
		h.mu.Unlock()
		return nil, false
	}
	c := &sseClient{
		id: h.nextID.Add(1),
		ch: make(chan Event, sseClientBufSize),
	}
	h.clients[c.id] = c
	count := len(h.clients)
	cb := h.onClientCountChange
	h.mu.Unlock()

	if cb != nil {
		cb(count)
	}
	return c, true
}

func (h *EventHub) unsubscribe(id uint64) {
	h.mu.Lock()
	c, ok := h.clients[id]
	if !ok {
		h.mu.Unlock()
		return
	}
	delete(h.clients, id)
	close(c.ch)
	count := len(h.clients)
	cb := h.onClientCountChange
	h.mu.Unlock()

	if cb != nil {
		cb(count)
	}
}

func formatSSEFrame(ev Event) ([]byte, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	// JSON never contains raw newlines, so a single data: line is strictly spec-compliant.
	return []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", ev.Type, raw)), nil
}

// ServeHTTP streams Server-Sent Events to an authenticated client until disconnect
// or hub shutdown.
func (h *EventHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, NewAPIError(http.StatusMethodNotAllowed, "method_not_allowed",
			"Method not allowed on event stream.",
			"GET is required for Server-Sent Events.",
			"Connect using GET /api/events."))
		return
	}

	client, ok := h.subscribe()
	if !ok {
		writeAPIError(w, NewAPIError(http.StatusServiceUnavailable, "too_many_event_streams",
			"Maximum concurrent live event streams reached.",
			fmt.Sprintf("At most %d browser tabs can subscribe to live updates simultaneously.", h.maxClients),
			"Close unused OpenPrinterDriver browser tabs and retry."))
		return
	}
	defer h.unsubscribe(client.id)

	rc := http.NewResponseController(w)
	// Disable server write deadline on the long-lived SSE connection when supported.
	_ = rc.SetWriteDeadline(time.Time{})

	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Connection", "keep-alive")
	hdr.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	readyFrame, err := formatSSEFrame(Event{
		Type:      EventReady,
		Timestamp: time.Now().UTC(),
		Data:      map[string]any{"clients": h.ClientCount()},
	})
	if err == nil {
		if _, werr := w.Write(readyFrame); werr != nil {
			return
		}
		_ = rc.Flush()
	}

	ticker := time.NewTicker(h.heartbeat)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-client.ch:
			if !open {
				return
			}
			msg, err := formatSSEFrame(ev)
			if err != nil {
				continue
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}
