package respondingtimeout

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/traefik/traefik/v3/pkg/middlewares"
)

// progressSize is the smallest write whose completion shows that the client is taking data.
// A smaller one may only have been buffered: quic-go holds back up to a packet, and its HTTP/3 server up to 4 KiB.
const progressSize = 4 << 10

// chunkSize is the most written at once, so that a client which slowly reads a large write is seen making progress.
// It is also what tells the response holding the connection flow control window from the ones it starves: the former has
// written more than that, and the latter less. A response stopped by its own stream window, 64 KiB at the least by
// default, is neither starved nor evidence that the connection window is used up.
const chunkSize = 32 << 10

type clientConnKey struct{}

// clientConn tracks the responses in progress on a client connection which have a write stall timeout.
// Over HTTP/2 and HTTP/3 they share the connection flow control window, so one the client does not read can use it up
// and block all the others (RFC 9308, section 4.4).
type clientConn struct {
	// mu also guards the state of the responses.
	mu        sync.Mutex
	responses map[*stallWriter]struct{}
	// progressedAt is when the client last took data from any of the responses.
	progressedAt time.Time
	// cutAt is when a response was last cut off for holding up the others.
	cutAt time.Time
}

// AddClientConnOnContext returns a context for a client connection,
// from which the responses sharing that connection can tell that they hold each other up.
func AddClientConnOnContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, clientConnKey{}, &clientConn{})
}

// holder returns the response most likely to hold the window the others wait for: of those which wrote enough to hold a
// share of it, the one which has been waiting for the client for the longest time.
// There is none when the window is held by a response entirely sent: it is out of reach, and the others are not to blame.
func (c *clientConn) holder() *stallWriter {
	var longest *stallWriter
	for s := range c.responses {
		if s.contendedTimeout <= 0 || s.cut || s.blockedSince.IsZero() || s.written < chunkSize {
			continue
		}

		if longest == nil || s.blockedSince.Before(longest.blockedSince) {
			longest = s
		}
	}

	return longest
}

// stallWriter cuts off a response the client has stopped reading.
// Only the time spent in a blocked write counts: waiting for the backend is not the client's doing,
// and a response of any length goes through as long as the client keeps taking it.
type stallWriter struct {
	http.ResponseWriter

	ctx                context.Context
	responseController *http.ResponseController
	conn               *clientConn
	timeout            time.Duration
	contendedTimeout   time.Duration

	// The fields below are guarded by conn.mu.

	// blockedSince is when the write in progress started, and zero between writes.
	blockedSince time.Time
	written      int64
	// timer is left running between writes, rather than being reset on each of them.
	timer *time.Timer
	armed bool
	cut   bool
}

func newStallWriter(ctx context.Context, rw http.ResponseWriter, timeout, contendedTimeout time.Duration) *stallWriter {
	conn, ok := ctx.Value(clientConnKey{}).(*clientConn)
	if !ok {
		conn = &clientConn{}
	}

	s := &stallWriter{
		ResponseWriter:     rw,
		ctx:                ctx,
		responseController: http.NewResponseController(rw),
		conn:               conn,
		timeout:            timeout,
		contendedTimeout:   contendedTimeout,
	}

	conn.mu.Lock()
	defer conn.mu.Unlock()

	if conn.responses == nil {
		conn.responses = make(map[*stallWriter]struct{})
	}
	conn.responses[s] = struct{}{}

	return s
}

func (s *stallWriter) Write(b []byte) (int, error) {
	var written int
	for {
		chunk := b[:min(len(b), chunkSize)]

		s.block()
		n, err := s.ResponseWriter.Write(chunk)
		s.unblock(n)

		written += n
		if err != nil || len(chunk) == len(b) {
			return written, err
		}
		b = b[len(chunk):]
	}
}

// FlushError is preferred over Flush by http.ResponseController. Flushing writes to the client, hence may block as well.
func (s *stallWriter) FlushError() error {
	s.block()
	defer s.unblock(0)

	return s.responseController.Flush()
}

// SetWriteDeadline keeps a response which has been cut off from being resumed by a later deadline.
func (s *stallWriter) SetWriteDeadline(deadline time.Time) error {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()

	if s.cut {
		return nil
	}

	return s.responseController.SetWriteDeadline(deadline)
}

func (s *stallWriter) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

func (s *stallWriter) block() {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()

	s.blockedSince = time.Now()
	if s.armed {
		return
	}

	if next := s.nextCheck(s.blockedSince); next > 0 {
		s.arm(next)
	}
}

func (s *stallWriter) unblock(n int) {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()

	s.blockedSince = time.Time{}
	s.written += int64(n)
	if n >= progressSize {
		s.conn.progressedAt = time.Now()
	}
}

// release stops the checks, as the ResponseWriter must not be used once the handler has returned.
// It returns whether the response has been cut off.
func (s *stallWriter) release() bool {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()

	s.blockedSince = time.Time{}
	if s.timer != nil {
		s.timer.Stop()
	}
	delete(s.conn.responses, s)

	return s.cut
}

func (s *stallWriter) arm(next time.Duration) {
	s.armed = true
	if s.timer == nil {
		s.timer = time.AfterFunc(next, s.check)
		return
	}
	s.timer.Reset(next)
}

func (s *stallWriter) check() {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()

	s.armed = false
	if s.cut || s.blockedSince.IsZero() {
		return
	}

	now := time.Now()
	if s.timeout > 0 && now.Sub(s.blockedSince) >= s.timeout {
		s.cutOff(now, "Response cut off: the client stopped reading it")
		return
	}

	if s.starvable() && s.starvedFor(now) >= s.contendedTimeout {
		if holder := s.conn.holder(); holder != nil && now.Sub(holder.blockedSince) >= s.contendedTimeout {
			s.conn.cutAt = now
			holder.cutOff(now, "Response cut off: the client stopped reading it, which held up another response on the connection")
		}
	}

	if next := s.nextCheck(now); next > 0 {
		s.arm(next)
	}
}

// nextCheck returns when the write in progress has to be checked, and zero if no timeout applies to it.
func (s *stallWriter) nextCheck(now time.Time) time.Duration {
	var next time.Duration
	if s.timeout > 0 {
		next = s.timeout - now.Sub(s.blockedSince)
	}

	if !s.starvable() {
		return next
	}

	starved := s.starvedFor(now)
	if holder := s.conn.holder(); holder != nil {
		starved = min(starved, now.Sub(holder.blockedSince))
	}

	contended := s.contendedTimeout - starved
	if contended <= 0 {
		// Nothing can be cut off for now.
		contended = s.contendedTimeout
	}

	if next == 0 {
		return contended
	}
	return min(next, contended)
}

// starvable returns whether the response can be held up by another one, rather than waiting for the client to read it.
func (s *stallWriter) starvable() bool {
	return s.contendedTimeout > 0 && s.written < chunkSize
}

// starvedFor returns how long the response has been blocked with the client taking no data from any other one.
func (s *stallWriter) starvedFor(now time.Time) time.Duration {
	return min(now.Sub(s.blockedSince), s.conn.stuckFor(now))
}

// stuckFor returns how long the client has taken no data from any response, counting again from the last one cut off:
// the client needs time to give back the window it used, and the next response in line is not to blame meanwhile.
func (c *clientConn) stuckFor(now time.Time) time.Duration {
	since := c.progressedAt
	if c.cutAt.After(since) {
		since = c.cutAt
	}

	return now.Sub(since)
}

// cutOff fails the write in progress and the next ones, for the handler to return and the response to be aborted.
// The client then gives back the flow control window used by the data it did not read.
func (s *stallWriter) cutOff(now time.Time, msg string) {
	s.cut = true

	logger := middlewares.GetLogger(s.ctx, name, typeName)
	logger.Info().
		Dur("blocked", now.Sub(s.blockedSince)).
		Int64("written", s.written).
		Msg(msg)

	if err := s.responseController.SetWriteDeadline(now); err != nil {
		logger.Error().Err(err).Msg("Unable to cut off a response the client stopped reading")
	}
}
