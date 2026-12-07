package netstack

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func newPipePair(t testing.TB) (*netTun, *Net, *netTun, *Net, func()) {
	t.Helper()
	addrA := netip.MustParseAddr("fd00::1")
	addrB := netip.MustParseAddr("fd00::2")
	devA, netA, err := CreateNetTUN([]netip.Addr{addrA}, nil, 1280)
	if err != nil {
		t.Fatalf("CreateNetTUN A: %v", err)
	}
	devB, netB, err := CreateNetTUN([]netip.Addr{addrB}, nil, 1280)
	if err != nil {
		_ = devA.Close()
		t.Fatalf("CreateNetTUN B: %v", err)
	}
	tunA := devA.(*netTun)
	tunB := devB.(*netTun)

	var wg sync.WaitGroup
	pump := func(src, dst *netTun) {
		defer wg.Done()
		buf := make([]byte, 2048)
		bufs := [][]byte{buf}
		sizes := []int{0}
		for {
			n, rerr := src.Read(bufs, sizes, 0)
			if rerr != nil || n == 0 {
				return
			}
			_, _ = dst.Write([][]byte{buf[:sizes[0]]}, 0)
		}
	}
	wg.Add(2)
	go pump(tunA, tunB)
	go pump(tunB, tunA)

	cleanup := func() {
		_ = devA.Close()
		_ = devB.Close()
		wg.Wait()
	}
	return tunA, netA, tunB, netB, cleanup
}

func TestNetTUNRoundTripTCP(t *testing.T) {
	_, netA, _, netB, cleanup := newPipePair(t)
	defer cleanup()

	ln, err := netB.ListenTCPAddrPort(netip.MustParseAddrPort("[fd00::2]:18080"))
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	payload := bytes.Repeat([]byte("wireguard-netstack-pool-test-"), 2048) // ~58 KiB
	errCh := make(chan error, 1)
	go func() {
		srv, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer srv.Close()
		_, cerr := io.Copy(srv, srv)
		errCh <- cerr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cli, err := netA.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("[fd00::2]:18080"))
	if err != nil {
		t.Fatalf("DialContextTCP: %v", err)
	}
	defer cli.Close()

	go func() {
		_, _ = cli.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch")
	}
	_ = cli.Close()
	if cerr := <-errCh; cerr != nil {
		t.Fatalf("server copy: %v", cerr)
	}
}

func BenchmarkNetTUNThroughputAlloc(b *testing.B) {
	_, netA, _, netB, cleanup := newPipePair(b)
	defer cleanup()

	ln, err := netB.ListenTCPAddrPort(netip.MustParseAddrPort("[fd00::2]:18081"))
	if err != nil {
		b.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		srv, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer srv.Close()
		_, _ = io.Copy(io.Discard, srv)
	}()

	cli, err := netA.DialContextTCPAddrPort(context.Background(), netip.MustParseAddrPort("[fd00::2]:18081"))
	if err != nil {
		b.Fatalf("DialContextTCP: %v", err)
	}

	chunk := bytes.Repeat([]byte("A"), 32<<10) // 32 KiB per op
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, werr := cli.Write(chunk); werr != nil {
			b.Fatalf("Write: %v", werr)
		}
	}
	b.StopTimer()
	_ = cli.Close()
	<-doneSrv
}
