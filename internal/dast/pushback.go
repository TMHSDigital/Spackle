package dast

import (
	"fmt"
	"hash/fnv"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// How the client reacts when the target pushes back. It never tries to
// look different (another address, other headers, a jittered pace): it
// slows down, waits when asked, and stops when the target keeps refusing.
const (
	// maxRetryAfter is the longest Retry-After the client waits out;
	// asked for longer, the scan stops.
	maxRetryAfter = 2 * time.Minute
	// maxSlow caps the slow-down: the pace halves per throttled answer, to
	// at most 1/8 of the scope's rate.
	maxSlow = 3
	// calmToRecover is how many answers in a row without a 429 or 503
	// win back one halving of the pace.
	calmToRecover = 20
	// blockRun is how many answers in a row, to blockPaths or more paths,
	// must be the same refusal page for the scan to stop as blocked, after
	// at least blockAfterNormal ordinary answers.
	blockRun         = 8
	blockPaths       = 4
	blockAfterNormal = 5
)

// pushBack is the client's record of the target's push-back. It is
// guarded by the client's mu.
type pushBack struct {
	stopAfter int // 429 or 503 answers before the scan stops
	throttled int // 429 or 503 answers so far
	slow      uint
	calm      int
	notBefore time.Time
	waited    time.Duration // total Retry-After time honored
	maxSlowed uint
	normal    int // answers below 400
	recent    []answerSig
	stopped   string // why the scan stopped, once it has
}

type answerSig struct {
	status int
	body   uint64
	path   string
}

// PushBack is what the target's push-back did to a run.
type PushBack struct {
	// Throttled counts 429 and 503 answers: each tested nothing.
	Throttled int
	// Waited is the time spent honoring Retry-After.
	Waited time.Duration
	// Slowed is the most the pace was divided by (1, 2, 4 or 8).
	Slowed int
	// Stopped says why the scan stopped, or is "".
	Stopped string
}

// PushBack reports how the target pushed back during the run.
func (c *Client) PushBack() PushBack {
	c.mu.Lock()
	defer c.mu.Unlock()
	return PushBack{Throttled: c.pb.throttled, Waited: c.pb.waited, Slowed: 1 << c.pb.maxSlowed, Stopped: c.pb.stopped}
}

// notePushBack reads one answer for push-back: a 429 or 503 is marked
// throttled, slows the pace and sets the time of the next request from
// its Retry-After; enough of them, a Retry-After too long, or a run of
// identical refusal pages stops the scan.
func (c *Client) notePushBack(h *hop) {
	now := time.Now()
	status := h.ex.Status
	c.mu.Lock()
	defer c.mu.Unlock()
	pb := &c.pb
	if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		h.ex.Throttled = true
		pb.throttled++
		pb.calm = 0
		if pb.slow < maxSlow {
			pb.slow++
			pb.maxSlowed = max(pb.maxSlowed, pb.slow)
		}
		note := fmt.Sprintf("throttled (%d): the pace was slowed to 1/%d of the scope's rate", status, 1<<pb.slow)
		if wait, ok := retryAfter(h.header.Get("Retry-After"), now); ok {
			if wait > maxRetryAfter {
				pb.stopped = fmt.Sprintf("it answered %d and asked to wait %s (Retry-After), longer than the %s Spackle waits", status, wait.Round(time.Second), maxRetryAfter)
			} else if wait > 0 {
				pb.notBefore = now.Add(wait)
				pb.waited += wait
				note += fmt.Sprintf(", and the next request waited %s as its Retry-After asked", wait.Round(time.Second))
			}
		}
		h.ex.Note = joinNote(h.ex.Note, note)
		if pb.stopped == "" && pb.throttled >= pb.stopAfter {
			pb.stopped = fmt.Sprintf("it answered 429 or 503 %d times (stop_after_throttled is %d in the scope)", pb.throttled, pb.stopAfter)
		}
	} else {
		pb.calm++
		if pb.calm >= calmToRecover && pb.slow > 0 {
			pb.slow--
			pb.calm = 0
		}
	}
	if status > 0 && status < 400 {
		pb.normal++
	}

	sum := fnv.New64a()
	_, _ = sum.Write(h.body)
	sig := answerSig{status: status, body: sum.Sum64()}
	if h.url != nil {
		sig.path = h.url.Path
	}
	pb.recent = append(pb.recent, sig)
	if len(pb.recent) > blockRun {
		pb.recent = pb.recent[len(pb.recent)-blockRun:]
	}
	if pb.stopped == "" && len(pb.recent) == blockRun && pb.normal >= blockAfterNormal {
		if paths, ok := sameRefusal(pb.recent); ok && paths >= blockPaths {
			pb.stopped = fmt.Sprintf("its last %d answers, to %d different paths, were the same %d page: the target, or something in front of it, is blocking the scan", blockRun, paths, pb.recent[0].status)
		}
	}
	if pb.stopped != "" {
		h.ex.Note = joinNote(h.ex.Note, "the scan stopped after this answer: "+pb.stopped)
	}
}

// sameRefusal reports whether every answer is the same 403, 429 or 503
// page, and to how many paths.
func sameRefusal(answers []answerSig) (int, bool) {
	first := answers[0]
	switch first.status {
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
	default:
		return 0, false
	}
	paths := map[string]bool{}
	for _, a := range answers {
		if a.status != first.status || a.body != first.body {
			return 0, false
		}
		paths[a.path] = true
	}
	return len(paths), true
}

// retryAfter reads a Retry-After value: seconds, or an HTTP date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0, false
		}
		if n > int(maxRetryAfter/time.Second)+1 {
			// Longer than Spackle waits; not multiplied, so it cannot overflow.
			return maxRetryAfter + time.Second, true
		}
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0), true
	}
	return 0, false
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
