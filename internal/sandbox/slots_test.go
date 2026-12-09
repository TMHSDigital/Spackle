package sandbox

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCPUSlotsWeightIsCeiledAndCapped(t *testing.T) {
	s := newCPUSlots(4)
	for _, c := range []struct {
		cpus float64
		want int
	}{{0, 1}, {0.5, 1}, {1, 1}, {1.5, 2}, {2, 2}, {16, 4}} {
		if got := s.weight(c.cpus); got != c.want {
			t.Errorf("weight(%v) = %d, want %d", c.cpus, got, c.want)
		}
	}
	if newCPUSlots(0).size != 1 {
		t.Error("a capacity below one must become one, or nothing could run")
	}
}

func TestCPUSlotsNeverExceedCapacity(t *testing.T) {
	s := newCPUSlots(6)
	var inUse, peak atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.acquire(context.Background(), 2); err != nil {
				t.Error(err)
				return
			}
			n := inUse.Add(2)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			inUse.Add(-2)
			s.release(2)
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > 6 || p < 4 {
		t.Fatalf("peak use was %d CPUs, want at most the capacity 6 (and more than one run at a time)", p)
	}
	if s.free != 6 {
		t.Fatalf("%d slots free after every run ended, want 6", s.free)
	}
}

func TestCPUSlotsWaitEndsWithTheContext(t *testing.T) {
	s := newCPUSlots(2)
	if _, err := s.acquire(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := s.acquire(ctx, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("acquire on a full semaphore returned %v, want the context's error", err)
	}
	s.release(2)
	if _, err := s.acquire(context.Background(), 2); err != nil {
		t.Fatalf("a cancelled waiter must not keep slots: %v", err)
	}
}

func TestCPUSlotsResizeKeepsRunsInUse(t *testing.T) {
	s := newCPUSlots(12)
	if _, err := s.acquire(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	s.resize(4)
	if s.size != 4 || s.free != 2 {
		t.Fatalf("after shrinking to 4 with 2 in use: size %d free %d, want 4 and 2", s.size, s.free)
	}
	s.release(2)
	if s.free != 4 {
		t.Fatalf("%d free after the run ended, want 4", s.free)
	}
}

func TestCPUSlotsWaiterLargerThanAShrunkCapacityStillRuns(t *testing.T) {
	s := newCPUSlots(8)
	if _, err := s.acquire(context.Background(), 8); err != nil {
		t.Fatal(err)
	}
	got := make(chan int, 1)
	go func() {
		n, err := s.acquire(context.Background(), 6)
		if err != nil {
			t.Error(err)
		}
		got <- n
	}()
	time.Sleep(10 * time.Millisecond)
	s.resize(4)
	s.release(8)
	select {
	case n := <-got:
		if n != 4 {
			t.Fatalf("the waiter took %d slots, want the whole new capacity 4", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a run asking for more than the shrunk capacity waited forever")
	}
}
