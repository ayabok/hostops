package console

import "sync"

const defaultRingBufferCap = 512 * 1024

// OutputRingBuffer stores recent terminal output bytes indexed by a monotonically
// increasing byte offset sequence number so reconnecting clients can replay
// missed output without duplicating or dropping frames.
type OutputRingBuffer struct {
	mu      sync.Mutex
	buf     []byte
	cap     int
	start   int // ring read index of baseSeq
	size    int // number of valid bytes currently stored (<= cap)
	baseSeq uint64
	headSeq uint64
}

// NewOutputRingBuffer creates a fixed-capacity ring buffer.
// Non-positive capacity defaults to 512 KiB.
func NewOutputRingBuffer(capacityBytes int) *OutputRingBuffer {
	if capacityBytes <= 0 {
		capacityBytes = defaultRingBufferCap
	}
	return &OutputRingBuffer{
		buf: make([]byte, capacityBytes),
		cap: capacityBytes,
	}
}

// Write appends p to the ring buffer, overwriting oldest bytes if capacity is
// exceeded, and returns the [startSeq, endSeq) byte range assigned to p.
func (r *OutputRingBuffer) Write(p []byte) (startSeq, endSeq uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	startSeq = r.headSeq
	if len(p) == 0 {
		return startSeq, startSeq
	}
	endSeq = startSeq + uint64(len(p))
	r.headSeq = endSeq

	if len(p) >= r.cap {
		// Only the trailing r.cap bytes fit in the ring.
		tail := p[len(p)-r.cap:]
		copy(r.buf, tail)
		r.start = 0
		r.size = r.cap
		r.baseSeq = endSeq - uint64(r.cap)
		return startSeq, endSeq
	}

	overflow := (r.size + len(p)) - r.cap
	if overflow > 0 {
		r.start = (r.start + overflow) % r.cap
		r.size -= overflow
		r.baseSeq += uint64(overflow)
	}

	writeIdx := (r.start + r.size) % r.cap
	firstPart := r.cap - writeIdx
	if firstPart >= len(p) {
		copy(r.buf[writeIdx:], p)
	} else {
		copy(r.buf[writeIdx:], p[:firstPart])
		copy(r.buf[0:], p[firstPart:])
	}
	r.size += len(p)
	return startSeq, endSeq
}

// ReadSince returns a copy of all buffered bytes starting at max(sinceSeq, baseSeq)
// up to headSeq. If sinceSeq < baseSeq, truncated is true.
func (r *OutputRingBuffer) ReadSince(sinceSeq uint64) (data []byte, startSeq, endSeq uint64, truncated bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	endSeq = r.headSeq
	if sinceSeq < r.baseSeq {
		truncated = true
		sinceSeq = r.baseSeq
	}
	if sinceSeq >= r.headSeq {
		return nil, r.headSeq, r.headSeq, truncated
	}

	offset := int(sinceSeq - r.baseSeq)
	avail := r.size - offset
	out := make([]byte, avail)
	readIdx := (r.start + offset) % r.cap
	firstPart := r.cap - readIdx
	if firstPart >= avail {
		copy(out, r.buf[readIdx:readIdx+avail])
	} else {
		copy(out, r.buf[readIdx:])
		copy(out[firstPart:], r.buf[:avail-firstPart])
	}
	return out, sinceSeq, endSeq, truncated
}

// Bounds returns the current [baseSeq, headSeq) window and retained byte count.
func (r *OutputRingBuffer) Bounds() (baseSeq, headSeq uint64, bufferedBytes int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.baseSeq, r.headSeq, r.size
}
