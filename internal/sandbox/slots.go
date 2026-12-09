package sandbox

import (
	"context"
	"fmt"
	"math"
	goruntime "runtime"
	"sync"
)

// hostSlots bounds the CPUs that sandbox runs of this process ask for at
// once, so parallel investigations (and parallel benchmark fixtures, which
// share the process) do not start more containers than the engine can run.
// It is sized from the host's CPUs, then from the engine's once the runtime
// is detected.
// Without it a dozen proofs that each compile Go from a cold cache share a
// few cores, and every one of them runs into its timeout. A run waits for its
// share before its timeout starts, so waiting never counts against it.
var hostSlots = newCPUSlots(goruntime.NumCPU())

// cpuSlots is a counting semaphore over CPUs. A request larger than the whole
// capacity is served as the whole capacity, so it runs alone rather than
// never.
type cpuSlots struct {
	mu      sync.Mutex
	free    int
	size    int
	changed chan struct{}
}

func newCPUSlots(n int) *cpuSlots {
	if n < 1 {
		n = 1
	}
	return &cpuSlots{free: n, size: n, changed: make(chan struct{})}
}

// weight is the number of slots a run with the given CPU limit takes. The
// caller holds s.mu.
func (s *cpuSlots) weight(cpus float64) int {
	n := int(math.Ceil(cpus))
	if n < 1 {
		n = 1
	}
	if n > s.size {
		n = s.size
	}
	return n
}

// acquire waits until a run with the given CPU limit fits and takes its
// slots, or returns an error when ctx ends first. It returns the number of
// slots taken, to be given back with release. The weight is worked out under
// the lock each time, so a run never waits for more than the capacity.
func (s *cpuSlots) acquire(ctx context.Context, cpus float64) (int, error) {
	for {
		s.mu.Lock()
		n := s.weight(cpus)
		if s.free >= n {
			s.free -= n
			s.mu.Unlock()
			return n, nil
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return 0, fmt.Errorf("sandbox: run cancelled while waiting for other sandbox runs to finish: %w", ctx.Err())
		}
	}
}

// resize sets the capacity to n (at least one). Slots in use stay in use, so
// free may be negative until enough runs end.
func (s *cpuSlots) resize(n int) {
	if n < 1 {
		n = 1
	}
	s.mu.Lock()
	s.free += n - s.size
	s.size = n
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

// release gives back n slots and wakes every waiter to try again.
func (s *cpuSlots) release(n int) {
	s.mu.Lock()
	s.free += n
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}
