package controller

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestOnePerAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := func(address string) context.Context {
			return peer.NewContext(t.Context(), &peer.Peer{Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(address))})
		}
		answer := make(chan error)
		calls := 0
		authenticate := onePerAddress(func(context.Context) (identity, error) {
			calls++
			return identity{}, <-answer
		})
		// open starts a stream and reports whether it gets a place.
		open := func(ctx context.Context) bool {
			done, before := make(chan error, 1), calls
			go func() {
				_, err := authenticate(ctx)
				done <- err
			}()
			synctest.Wait()
			if calls != before {
				return true
			}
			if err := <-done; status.Code(err) != codes.ResourceExhausted {
				t.Errorf("a stream without a place got %v, want ResourceExhausted", err)
			}
			return false
		}
		check := func(name, address string, want bool) {
			t.Helper()
			if got := open(client(address)); got != want {
				t.Errorf("%s: the stream got a place = %v, want %v", name, got, want)
			}
		}

		check("first stream", "10.0.0.1:1", true)
		check("same address", "10.0.0.1:2", false)
		check("mapped address", "[::ffff:10.0.0.1]:3", false)
		check("other address", "10.0.0.2:1", true)
		answer <- nil
		answer <- nil
		synctest.Wait()
		canceled, cancel := context.WithCancel(client("10.0.0.1:4"))
		if !open(canceled) {
			t.Error("no stream got a place after a success")
		}
		cancel()
		answer <- errUnauthenticated
		time.Sleep(time.Second - 1)
		check("before the end of the second", "10.0.0.1:5", false)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		check("after the second", "10.0.0.1:6", true)
		answer <- nil
	})
}
