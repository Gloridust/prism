package prism

import (
	"math"
	"sync"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// Brutal is a fixed-rate QUIC congestion controller for lossy long-haul links,
// after the algorithm Hysteria popularised. Loss-based controllers (quic-go's
// default Cubic) read random loss as congestion and shrink the window; on a
// path that drops 30% of packets regardless of load they collapse to a few
// hundred kbit/s. Brutal instead sends at a configured rate and, when packets
// are lost, sends proportionally more so that the delivered rate stays at the
// target. It is only safe when the configured rate is at or below what the
// path can really carry: set too high, it floods the bottleneck.
//
// The ACK rate is sampled over the last brutalSlots seconds. It is floored at
// brutalMinAckRate so that a path in real trouble is not hit with more than
// 1/brutalMinAckRate times the target rate.

const (
	brutalSlots          = 5
	brutalMinSampleCount = 50
	brutalMinAckRate     = 0.8
	brutalCwndMultiplier = 2.0
	// fallbackCwnd is used before the first RTT sample.
	brutalFallbackCwnd = 10240
)

type brutalSlot struct {
	second int64
	acked  uint64
	lost   uint64
}

// BrutalSender implements congestion.CongestionControl.
type BrutalSender struct {
	mu              sync.Mutex
	rtt             congestion.RTTStatsProvider
	bps             congestion.ByteCount // target delivered rate, bytes/s
	maxDatagramSize congestion.ByteCount
	pacer           *brutalPacer
	slots           [brutalSlots]brutalSlot
	ackRate         float64
	now             func() time.Time // for tests
}

var _ congestion.CongestionControl = (*BrutalSender)(nil)

// NewBrutal returns a Brutal controller targeting mbps megabits per second of
// delivered payload. initialPacketSize must be the connection's own starting
// datagram size (quic.Conn.InitialPacketSize), as the fork requires.
func NewBrutal(mbps int, initialPacketSize congestion.ByteCount) *BrutalSender {
	b := &BrutalSender{
		bps:             congestion.ByteCount(mbps) * 1_000_000 / 8,
		maxDatagramSize: initialPacketSize,
		ackRate:         1,
		now:             time.Now,
	}
	b.pacer = newBrutalPacer(func() congestion.ByteCount {
		return congestion.ByteCount(float64(b.bps) / b.ackRate)
	})
	b.pacer.setMaxDatagramSize(initialPacketSize)
	return b
}

func (b *BrutalSender) SetRTTStatsProvider(p congestion.RTTStatsProvider) { b.rtt = p }

func (b *BrutalSender) TimeUntilSend(congestion.ByteCount) monotime.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pacer.timeUntilSend()
}

func (b *BrutalSender) HasPacingBudget(now monotime.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pacer.budget(now) >= b.maxDatagramSize
}

func (b *BrutalSender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight <= b.GetCongestionWindow()
}

func (b *BrutalSender) GetCongestionWindow() congestion.ByteCount {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cwndLocked()
}

func (b *BrutalSender) cwndLocked() congestion.ByteCount {
	var rtt time.Duration
	if b.rtt != nil {
		rtt = b.rtt.SmoothedRTT()
	}
	if rtt <= 0 {
		return brutalFallbackCwnd
	}
	cwnd := congestion.ByteCount(float64(b.bps) * rtt.Seconds() * brutalCwndMultiplier / b.ackRate)
	return max(cwnd, b.maxDatagramSize)
}

func (b *BrutalSender) OnPacketSent(sentTime monotime.Time, _ congestion.ByteCount, _ congestion.PacketNumber, bytes congestion.ByteCount, _ bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pacer.sentPacket(sentTime, bytes)
}

func (b *BrutalSender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.slotLocked().acked++
	b.updateAckRateLocked()
}

// OnCongestionEvent is called once per lost packet. ECN congestion marks
// arrive with lostBytes == 0; Brutal deliberately ignores them.
func (b *BrutalSender) OnCongestionEvent(_ congestion.PacketNumber, lostBytes congestion.ByteCount, _ congestion.ByteCount) {
	if lostBytes == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.slotLocked().lost++
	b.updateAckRateLocked()
}

func (b *BrutalSender) slotLocked() *brutalSlot {
	sec := b.now().Unix()
	s := &b.slots[sec%brutalSlots]
	if s.second != sec {
		*s = brutalSlot{second: sec}
	}
	return s
}

func (b *BrutalSender) updateAckRateLocked() {
	minSec := b.now().Unix() - brutalSlots
	var acked, lost uint64
	for _, s := range b.slots {
		if s.second > minSec {
			acked += s.acked
			lost += s.lost
		}
	}
	if acked+lost < brutalMinSampleCount {
		b.ackRate = 1
		return
	}
	b.ackRate = math.Max(float64(acked)/float64(acked+lost), brutalMinAckRate)
}

// AckRate reports the currently assumed delivery ratio (for logs and tests).
func (b *BrutalSender) AckRate() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ackRate
}

func (b *BrutalSender) SetMaxDatagramSize(size congestion.ByteCount) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxDatagramSize = size
	b.pacer.setMaxDatagramSize(size)
}

func (b *BrutalSender) MaybeExitSlowStart()          {}
func (b *BrutalSender) OnRetransmissionTimeout(bool) {}
func (b *BrutalSender) InSlowStart() bool            { return false }
func (b *BrutalSender) InRecovery() bool             { return false }

// --- pacer ---

const (
	brutalMaxBurstPackets    = 10
	brutalBurstDelayMultiple = 4
	brutalMinPacingDelay     = time.Millisecond
)

// brutalPacer is a token bucket refilled at the controller's send rate.
type brutalPacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     monotime.Time
	rate             func() congestion.ByteCount // bytes/s
}

func newBrutalPacer(rate func() congestion.ByteCount) *brutalPacer {
	return &brutalPacer{rate: rate}
}

func (p *brutalPacer) maxBurstSize() congestion.ByteCount {
	byRate := congestion.ByteCount(brutalBurstDelayMultiple * brutalMinPacingDelay.Seconds() * float64(p.rate()))
	return max(byRate, brutalMaxBurstPackets*p.maxDatagramSize)
}

func (p *brutalPacer) budget(now monotime.Time) congestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	elapsed := now.Sub(p.lastSentTime)
	if elapsed < 0 {
		elapsed = 0
	}
	b := p.budgetAtLastSent + congestion.ByteCount(float64(p.rate())*elapsed.Seconds())
	return min(p.maxBurstSize(), b)
}

func (p *brutalPacer) sentPacket(at monotime.Time, size congestion.ByteCount) {
	b := p.budget(at)
	if size > b {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = b - size
	}
	p.lastSentTime = at
}

func (p *brutalPacer) setMaxDatagramSize(s congestion.ByteCount) { p.maxDatagramSize = s }

// timeUntilSend returns the zero Time when a packet may go out now.
func (p *brutalPacer) timeUntilSend() monotime.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	rate := p.rate()
	if rate <= 0 {
		return p.lastSentTime.Add(brutalMinPacingDelay)
	}
	wait := time.Duration(math.Ceil(float64(p.maxDatagramSize-p.budgetAtLastSent) * 1e9 / float64(rate)))
	return p.lastSentTime.Add(max(wait, brutalMinPacingDelay))
}
