package prism

import (
	"math"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

type fakeRTT struct{ srtt time.Duration }

func (f fakeRTT) MinRTT() time.Duration                  { return f.srtt }
func (f fakeRTT) LatestRTT() time.Duration               { return f.srtt }
func (f fakeRTT) SmoothedRTT() time.Duration             { return f.srtt }
func (f fakeRTT) MeanDeviation() time.Duration           { return 0 }
func (f fakeRTT) MaxAckDelay() time.Duration             { return 0 }
func (f fakeRTT) PTO(bool) time.Duration                 { return 3 * f.srtt }
func (f fakeRTT) UpdateRTT(time.Duration, time.Duration) {}
func (f fakeRTT) SetMaxAckDelay(time.Duration)           {}
func (f fakeRTT) SetInitialRTT(time.Duration)            {}

func newTestBrutal(mbps int, rtt time.Duration) (*BrutalSender, *time.Time) {
	b := NewBrutal(mbps, 1200)
	b.SetRTTStatsProvider(fakeRTT{rtt})
	clock := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return clock }
	return b, &clock
}

func TestBrutalCwndBeforeFirstRTT(t *testing.T) {
	b := NewBrutal(100, 1200)
	b.SetRTTStatsProvider(fakeRTT{})
	if got := b.GetCongestionWindow(); got != brutalFallbackCwnd {
		t.Fatalf("cwnd without RTT = %d, want %d", got, brutalFallbackCwnd)
	}
}

func TestBrutalCwndIsRateTimesRTT(t *testing.T) {
	b, _ := newTestBrutal(80, 100*time.Millisecond) // 10 MB/s
	// 10e6 B/s * 0.1 s * 2 / ackRate(1) = 2e6
	if got := b.GetCongestionWindow(); got != 2_000_000 {
		t.Fatalf("cwnd = %d, want 2000000", got)
	}
	if !b.CanSend(1_999_999) || b.CanSend(2_000_001) {
		t.Fatal("CanSend does not follow the window")
	}
}

func TestBrutalAckRateTracksLoss(t *testing.T) {
	b, _ := newTestBrutal(80, 100*time.Millisecond)
	// Under the sample threshold the ACK rate stays at 1.
	for range 10 {
		b.OnCongestionEvent(1, 1200, 0)
	}
	if r := b.AckRate(); r != 1 {
		t.Fatalf("ack rate with %d samples = %v, want 1", 10, r)
	}
	// 90 acks + 10 losses -> 0.9, and the window grows by 1/0.9.
	for range 90 {
		b.OnPacketAcked(1, 1200, 0, 0)
	}
	if r := b.AckRate(); math.Abs(r-0.9) > 1e-9 {
		t.Fatalf("ack rate = %v, want 0.9", r)
	}
	ackRate := 0.9
	want := congestion.ByteCount(10_000_000 * 0.1 * 2 / ackRate)
	if got := b.GetCongestionWindow(); got != want {
		t.Fatalf("cwnd = %d, want %d", got, want)
	}
}

func TestBrutalAckRateFloor(t *testing.T) {
	b, _ := newTestBrutal(80, 100*time.Millisecond)
	for range 50 {
		b.OnPacketAcked(1, 1200, 0, 0)
	}
	for range 150 { // 25% delivered
		b.OnCongestionEvent(1, 1200, 0)
	}
	if r := b.AckRate(); r != brutalMinAckRate {
		t.Fatalf("ack rate = %v, want floor %v", r, brutalMinAckRate)
	}
}

func TestBrutalIgnoresECNMarks(t *testing.T) {
	b, _ := newTestBrutal(80, 100*time.Millisecond)
	for range 60 {
		b.OnPacketAcked(1, 1200, 0, 0)
	}
	for range 60 {
		b.OnCongestionEvent(1, 0, 0) // CE mark, nothing lost
	}
	if r := b.AckRate(); r != 1 {
		t.Fatalf("ECN marks changed the ack rate to %v", r)
	}
}

func TestBrutalOldSlotsExpire(t *testing.T) {
	b, clock := newTestBrutal(80, 100*time.Millisecond)
	for range 50 {
		b.OnCongestionEvent(1, 1200, 0)
	}
	for range 50 {
		b.OnPacketAcked(1, 1200, 0, 0)
	}
	if r := b.AckRate(); r != brutalMinAckRate {
		t.Fatalf("ack rate = %v, want %v", r, brutalMinAckRate)
	}
	*clock = clock.Add((brutalSlots + 1) * time.Second)
	for range 60 {
		b.OnPacketAcked(1, 1200, 0, 0)
	}
	if r := b.AckRate(); r != 1 {
		t.Fatalf("losses older than %d s still count: ack rate %v", brutalSlots, r)
	}
}

// The pacer must release bytes at the target rate divided by the ACK rate.
func TestBrutalPacerRate(t *testing.T) {
	for _, tc := range []struct {
		mbps   int
		losses int // per 100 packets
	}{{8, 0}, {40, 0}, {40, 10}, {200, 0}} {
		b, _ := newTestBrutal(tc.mbps, 100*time.Millisecond)
		for range 100 - tc.losses {
			b.OnPacketAcked(1, 1200, 0, 0)
		}
		for range tc.losses {
			b.OnCongestionEvent(1, 1200, 0)
		}
		start := monotime.Now()
		now := start
		var sent congestion.ByteCount
		end := start.Add(2 * time.Second)
		for now.Before(end) {
			if next := b.TimeUntilSend(0); !next.IsZero() && next.After(now) {
				now = next
				continue
			}
			b.OnPacketSent(now, 0, 0, 1200, true)
			sent += 1200
		}
		got := float64(sent) * 8 / now.Sub(start).Seconds() / 1e6
		want := float64(tc.mbps) / b.AckRate()
		if math.Abs(got-want)/want > 0.05 {
			t.Errorf("%d Mbit/s with %d%% loss: paced %.2f Mbit/s, want %.2f", tc.mbps, tc.losses, got, want)
		}
	}
}

func TestBrutalMaxDatagramSize(t *testing.T) {
	b, _ := newTestBrutal(1, time.Microsecond)
	// A tiny rate*RTT product never drops the window below one packet.
	if got := b.GetCongestionWindow(); got != 1200 {
		t.Fatalf("cwnd = %d, want one datagram (1200)", got)
	}
	b.SetMaxDatagramSize(1400)
	if got := b.GetCongestionWindow(); got != 1400 {
		t.Fatalf("cwnd after MTU raise = %d, want 1400", got)
	}
}
