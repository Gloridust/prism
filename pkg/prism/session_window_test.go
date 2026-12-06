package prism

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func sendWin(st *Stream) int {
	st.wmu.Lock()
	defer st.wmu.Unlock()
	return st.sendWin
}

func waitSendWin(t *testing.T, st *Stream, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for sendWin(st) != want {
		if time.Now().After(deadline) {
			t.Fatalf("send window = %d, want %d", sendWin(st), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWithStreamWindowClamps(t *testing.T) {
	for in, want := range map[int]int{
		0:                     DefaultStreamWindow,
		-5:                    DefaultStreamWindow,
		1:                     baseStreamWindow,
		baseStreamWindow:      baseStreamWindow,
		8 << 20:               8 << 20,
		MaxStreamWindow + 1:   MaxStreamWindow,
		1 << 40 /* 64-bit */ : MaxStreamWindow,
	} {
		s := &Session{recvWindow: DefaultStreamWindow}
		WithStreamWindow(in)(s)
		if s.recvWindow != want {
			t.Errorf("WithStreamWindow(%d) = %d, want %d", in, s.recvWindow, want)
		}
	}
}

// Two current peers each get the window the other side grants, in both
// directions, without any extra round trip for the client's receive side.
func TestStreamWindowGrantBothWays(t *testing.T) {
	a, b := net.Pipe()
	k1, k2 := bytes.Repeat([]byte{1}, keySize), bytes.Repeat([]byte{2}, keySize)
	cli, _ := NewSession(a, &Keys{Send: k1, Recv: k2}, true, WithStreamWindow(8<<20))
	srv, _ := NewSession(b, &Keys{Send: k2, Recv: k1}, false, WithStreamWindow(2<<20))
	defer cli.Close()
	defer srv.Close()

	cst, err := cli.OpenStream("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	sst, err := srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	waitSendWin(t, sst, 8<<20) // server -> client: the client's window
	waitSendWin(t, cst, 2<<20) // client -> server: the server's window
}

// Against a peer that never grants extra credit (any version before the window
// became configurable), a current sender keeps to the 512 KiB baseline.
func TestStreamWindowLegacyReceiver(t *testing.T) {
	sess, _ := hostilePair(t, true)
	st, err := sess.OpenStream("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		st.Write(make([]byte, 2*baseStreamWindow))
		close(done)
	}()
	waitSendWin(t, st, 0)
	select {
	case <-done:
		t.Fatal("Write finished without credit beyond the baseline")
	case <-time.After(100 * time.Millisecond):
	}
}

// A session set to the baseline window speaks exactly the old wire protocol:
// SYN alone, no WND grant.
func TestStreamWindowBaselineSendsNoGrant(t *testing.T) {
	a, b := net.Pipe()
	rec := &wireSizes{Conn: a, sizes: make(chan int, 16)}
	k1, k2 := bytes.Repeat([]byte{1}, keySize), bytes.Repeat([]byte{2}, keySize)
	cli, _ := NewSession(rec, &Keys{Send: k1, Recv: k2}, true, WithStreamWindow(baseStreamWindow))
	srv, _ := NewSession(b, &Keys{Send: k2, Recv: k1}, false)
	defer cli.Close()
	defer srv.Close()
	if _, err := cli.OpenStream("example.com:443"); err != nil {
		t.Fatal(err)
	}
	enc, _ := EncodeAddr("example.com:443")
	if got, want := <-rec.sizes, 2+tagSize+hdrSize+len(enc); got != want {
		t.Fatalf("SYN write is %d bytes, want a bare SYN of %d", got, want)
	}
}

// legacySender drives a stream the way every release before configurable
// windows did: it starts at 512 KiB, clamps any credit to that, and blocks when
// it runs out. A current receiver must neither stall it nor tear it down.
func TestStreamWindowLegacySender(t *testing.T) {
	a, b := net.Pipe()
	k1, k2 := bytes.Repeat([]byte{1}, keySize), bytes.Repeat([]byte{2}, keySize)
	srv, _ := NewSession(b, &Keys{Send: k2, Recv: k1}, false)
	defer srv.Close()
	defer a.Close()
	send, _ := NewAEAD(k1)
	recv, _ := NewAEAD(k2)
	old := &rawPeer{conn: a, send: send, recv: recv}

	credit := make(chan uint32, 1024)
	go func() { // the old peer's read loop: collect WND credits for stream 1
		var ctr uint64
		hdr := make([]byte, 2)
		for {
			if _, err := io.ReadFull(a, hdr); err != nil {
				return
			}
			ct := make([]byte, be.Uint16(hdr))
			if _, err := io.ReadFull(a, ct); err != nil {
				return
			}
			plain, err := recv.Open(ctr, ct, nil)
			ctr++
			if err != nil || len(plain) < hdrSize {
				return
			}
			if plain[0] == cmdWnd && be.Uint32(plain[1:5]) == 1 {
				credit <- be.Uint32(plain[hdrSize:])
			}
		}
	}()

	const size = 6 << 20
	payload := make([]byte, size)
	rand.Read(payload)
	got := make(chan []byte, 1)
	go func() {
		st, err := srv.Accept()
		if err != nil {
			got <- nil
			return
		}
		data, _ := io.ReadAll(st)
		got <- data
	}()

	target, _ := EncodeAddr("example.com:443")
	if err := old.frame(cmdSYN, 1, target); err != nil {
		t.Fatal(err)
	}
	win := baseStreamWindow
	for off := 0; off < size; {
		for win == 0 {
			select {
			case c := <-credit:
				win = min(baseStreamWindow, win+int(c)) // the old clamp
			case <-srv.Done():
				t.Fatalf("receiver tore the session down: %v", srv.closeErr)
			case <-time.After(3 * time.Second):
				t.Fatalf("old sender stalled at %d of %d bytes", off, size)
			}
		}
		n := min(maxPayload, win, size-off)
		if err := old.frame(cmdData, 1, payload[off:off+n]); err != nil {
			t.Fatal(err)
		}
		off += n
		win -= n
		// Absorb credit that is already here, as the old read loop would.
		for drained := false; !drained; {
			select {
			case c := <-credit:
				win = min(baseStreamWindow, win+int(c))
			default:
				drained = true
			}
		}
	}
	old.frame(cmdFIN, 1, nil)
	if data := <-got; !bytes.Equal(data, payload) {
		t.Fatalf("received %d bytes, want the %d sent intact", len(data), size)
	}
}
