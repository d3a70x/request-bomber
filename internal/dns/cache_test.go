package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type fakeResolver struct{ calls atomic.Int64 }

func (f *fakeResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	f.calls.Add(1)
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
}
func TestCacheReusesAndExpires(t *testing.T) {
	r := &fakeResolver{}
	c := NewCache(35*time.Millisecond, r)
	for i := 0; i < 2; i++ {
		if _, _, err := c.Lookup(context.Background(), "LOCALHOST."); err != nil {
			t.Fatal(err)
		}
	}
	if r.calls.Load() != 1 {
		t.Fatalf("lookups=%d, want 1", r.calls.Load())
	}
	time.Sleep(45 * time.Millisecond)
	if _, _, err := c.Lookup(context.Background(), "localhost"); err != nil {
		t.Fatal(err)
	}
	if r.calls.Load() != 2 {
		t.Fatalf("lookups=%d after expiry", r.calls.Load())
	}
}

type slowResolver struct{ calls atomic.Int64 }

func (f *slowResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	f.calls.Add(1)
	time.Sleep(20 * time.Millisecond)
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
}
func TestCacheCoalescesConcurrentMisses(t *testing.T) {
	r := &slowResolver{}
	c := NewCache(time.Minute, r)
	done := make(chan struct{}, 16)
	for i := 0; i < 16; i++ {
		go func() {
			_, _, err := c.Lookup(context.Background(), "localhost")
			if err != nil {
				t.Error(err)
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 16; i++ {
		<-done
	}
	if r.calls.Load() != 1 {
		t.Fatalf("concurrent resolver calls=%d, want 1", r.calls.Load())
	}
}
