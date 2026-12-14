package route

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
)

// A FIN ends only one direction. Bound the remaining direction by inactivity,
// not by its total duration. Full-duplex connections never start a timer.
type tcpRelay struct {
	local, remote net.Conn
	idle          time.Duration
	done          atomic.Bool
	mu            sync.Mutex
	closed        bool
	lastActivity  time.Time
	timer         *time.Timer
}

func (r *tcpRelay) progress(n int64) {
	if n <= 0 || !r.done.Load() {
		return
	}
	r.mu.Lock()
	r.lastActivity = time.Now()
	r.mu.Unlock()
}

func (r *tcpRelay) startIdleTimer() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.lastActivity = time.Now()
	r.timer = time.AfterFunc(r.idle, r.expire)
}

func (r *tcpRelay) expire() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if remaining := r.idle - time.Since(r.lastActivity); remaining > 0 {
		r.timer.Reset(remaining)
		r.mu.Unlock()
		return
	}
	r.closeLocked()
}

func (r *tcpRelay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	return r.closeLocked()
}

// Release the lock before Close can re-enter the tracker or unblock a copy.
func (r *tcpRelay) closeLocked() error {
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	return common.Close(r.local, r.remote)
}
