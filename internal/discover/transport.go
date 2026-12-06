package discover

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

// readLimit is how much of a response body the recorder buffers: more than
// the Prober ever reads (256 KiB), so the Prober sees what it would have.
const readLimit = 256<<10 + 1

// pacer lets one request start at most every interval, across every
// request of the run (sources and probes alike).
type pacer struct {
	mu       sync.Mutex
	interval time.Duration
	last     time.Time
}

func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.interval > 0 && !p.last.IsZero() {
		if d := time.Until(p.last.Add(p.interval)); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	p.last = time.Now()
	return nil
}

// exchange is one request and what came back, as a vector records it.
type exchange struct {
	Method       string
	URL          string // as sent
	Host         string // the request's host
	Status       int
	ContentType  string
	Location     string
	Headers      map[string]string
	Body         []byte
	Truncated    bool // Body was cut at the draft limit
	NetworkError bool
}

// recordedHeaders are the response headers a probe reads besides
// Content-Type and Location.
var recordedHeaders = []string{"Link", "ETag", "Last-Modified", "Cache-Control"}

// transport paces every request and, while a tape is set (during a probe),
// records each exchange, buffering at most readLimit of each body. Requests
// go one at a time, so one tape is enough.
type transport struct {
	base      http.RoundTripper
	pacer     *pacer
	bodyLimit int

	mu   sync.Mutex
	tape *[]exchange
}

func (t *transport) record(tape *[]exchange) {
	t.mu.Lock()
	t.tape = tape
	t.mu.Unlock()
}

func (t *transport) add(e exchange) {
	t.mu.Lock()
	if t.tape != nil {
		*t.tape = append(*t.tape, e)
	}
	t.mu.Unlock()
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.pacer.wait(req.Context()); err != nil {
		return nil, err
	}
	t.mu.Lock()
	recording := t.tape != nil
	t.mu.Unlock()
	if !recording { // a source request: passed through whole
		return t.base.RoundTrip(req)
	}
	e := exchange{Method: req.Method, URL: req.URL.String(), Host: req.URL.Host}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		if !isNonPublic(err) { // a refused host: nothing reached it, nothing to record
			e.NetworkError = true
			t.add(e)
		}
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	resp.Body.Close()
	if err != nil {
		e.NetworkError = true
		t.add(e)
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	e.Status = resp.StatusCode
	e.ContentType = resp.Header.Get("Content-Type")
	e.Location = resp.Header.Get("Location")
	for _, k := range recordedHeaders {
		if v := resp.Header.Get(k); v != "" {
			if e.Headers == nil {
				e.Headers = map[string]string{}
			}
			e.Headers[k] = v
		}
	}
	if t.bodyLimit >= 0 && len(body) > t.bodyLimit {
		body, e.Truncated = body[:t.bodyLimit], true
	}
	e.Body = body
	t.add(e)
	return resp, nil
}
