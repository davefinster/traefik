package respondingtimeout

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ptypes "github.com/traefik/paerser/types"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

const (
	block      = 32 << 10
	windowSize = 8 * block
)

// sharedWindow is the flow control window of an HTTP/2 or HTTP/3 connection:
// what is written to any response uses it up, until the client reads it or the response is aborted.
type sharedWindow struct {
	mu        sync.Mutex
	available int
	changed   chan struct{}
	// resetDelay is how long the client takes to give back what an aborted response had used.
	resetDelay time.Duration
}

func newSharedWindow() *sharedWindow {
	return &sharedWindow{available: windowSize, changed: make(chan struct{})}
}

func (w *sharedWindow) release(n int) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.available += n
	w.wake()
}

func (w *sharedWindow) wake() {
	close(w.changed)
	w.changed = make(chan struct{})
}

// windowWriter is the server side of a response on such a connection. As over HTTP/3, a write which failed because of
// the deadline can be followed by a successful one if the deadline is moved.
type windowWriter struct {
	http.ResponseWriter

	window   *sharedWindow
	unread   int
	deadline time.Time
}

func (w *windowWriter) Write(b []byte) (int, error) {
	w.window.mu.Lock()
	defer w.window.mu.Unlock()

	var written int
	for {
		// The client is given whatever fits in the window, not only entire writes.
		n := min(len(b)-written, w.window.available)
		w.window.available -= n
		w.unread += n
		written += n
		if written == len(b) {
			return written, nil
		}

		if err := w.wait(); err != nil {
			return written, err
		}
	}
}

// FlushError blocks until there is room in the window, as if something was left to send.
func (w *windowWriter) FlushError() error {
	w.window.mu.Lock()
	defer w.window.mu.Unlock()

	for w.window.available == 0 {
		if err := w.wait(); err != nil {
			return err
		}
	}

	return nil
}

func (w *windowWriter) SetWriteDeadline(deadline time.Time) error {
	w.window.mu.Lock()
	defer w.window.mu.Unlock()

	w.deadline = deadline
	w.window.wake()
	if wait := time.Until(deadline); wait > 0 {
		time.AfterFunc(wait, func() { w.window.release(0) })
	}

	return nil
}

func (w *windowWriter) wait() error {
	if !w.deadline.IsZero() && !w.deadline.After(time.Now()) {
		return os.ErrDeadlineExceeded
	}

	changed := w.window.changed
	w.window.mu.Unlock()
	<-changed
	w.window.mu.Lock()

	return nil
}

// read has the client take n bytes of the response.
func (w *windowWriter) read(n int) {
	w.window.mu.Lock()
	w.unread -= n
	w.window.mu.Unlock()

	w.window.release(n)
}

type response struct {
	writer *windowWriter
	done   chan struct{}
	// err is the error of the last write.
	err error
	// aborted tells that the stream was reset, rather than ended as a complete response.
	aborted bool
	// ended is when the handler returned, counted from the start of the response.
	ended time.Duration
}

func serve(ctx context.Context, t *testing.T, timeouts dynamic.RouterRespondingTimeouts, window *sharedWindow, handler func(rw http.ResponseWriter) error) *response {
	t.Helper()

	r := &response{writer: &windowWriter{ResponseWriter: httptest.NewRecorder(), window: window}, done: make(chan struct{})}
	h, err := WrapHandler(timeouts)(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { r.err = handler(rw) }))
	require.NoError(t, err)

	go func() {
		defer close(r.done)

		start := time.Now()
		defer func() {
			r.ended = time.Since(start)
			if recovered := recover(); recovered != nil {
				assert.Equal(t, http.ErrAbortHandler, recovered)
				r.aborted = true
				time.AfterFunc(window.resetDelay, func() { window.release(r.writer.unread) })
			}
		}()
		h.ServeHTTP(r.writer, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", http.NoBody))
	}()
	synctest.Wait()

	return r
}

// blocks returns a handler writing a response of n blocks.
func blocks(n int) func(rw http.ResponseWriter) error {
	return func(rw http.ResponseWriter) error {
		for range n {
			if _, err := rw.Write(make([]byte, block)); err != nil {
				return err
			}
		}
		return nil
	}
}

func (r *response) isDone() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// finish has the client read everything, for the handlers left waiting to return.
func finish(t *testing.T, responses ...*response) {
	t.Helper()

	for _, r := range responses {
		r.writer.window.release(1 << 30)
	}
	for _, r := range responses {
		<-r.done
		assert.NoError(t, r.err)
		assert.False(t, r.aborted)
	}
}

func stallTimeout(timeout time.Duration) dynamic.RouterRespondingTimeouts {
	return dynamic.RouterRespondingTimeouts{WriteStallTimeout: ptypes.Duration(timeout)}
}

func contendedTimeout(timeout time.Duration) dynamic.RouterRespondingTimeouts {
	return dynamic.RouterRespondingTimeouts{ContendedWriteStallTimeout: ptypes.Duration(timeout)}
}

func TestWriteStallTimeout_unreadResponse(t *testing.T) {
	testCases := []struct {
		desc     string
		timeouts dynamic.RouterRespondingTimeouts
		handler  func(rw http.ResponseWriter) error
	}{
		{
			desc:     "blocked write",
			timeouts: stallTimeout(5 * time.Second),
			handler:  blocks(100),
		},
		{
			desc:     "blocked flush",
			timeouts: stallTimeout(5 * time.Second),
			handler: func(rw http.ResponseWriter) error {
				if err := blocks(8)(rw); err != nil {
					return err
				}
				return http.NewResponseController(rw).Flush()
			},
		},
		{
			desc:     "with a contendedWriteStallTimeout",
			timeouts: dynamic.RouterRespondingTimeouts{WriteStallTimeout: ptypes.Duration(5 * time.Second), ContendedWriteStallTimeout: ptypes.Duration(time.Second)},
			handler:  blocks(100),
		},
		{
			desc:     "with a longer writeTimeout",
			timeouts: dynamic.RouterRespondingTimeouts{WriteStallTimeout: ptypes.Duration(5 * time.Second), WriteTimeout: new(ptypes.Duration(time.Minute))},
			handler:  blocks(100),
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := serve(t.Context(), t, test.timeouts, newSharedWindow(), test.handler)
				<-r.done

				require.ErrorIs(t, r.err, os.ErrDeadlineExceeded)
				assert.True(t, r.aborted)
				assert.Equal(t, 5*time.Second, r.ended)
			})
		})
	}
}

func TestWriteStallTimeout_shorterWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := serve(t.Context(), t, dynamic.RouterRespondingTimeouts{
			WriteStallTimeout: ptypes.Duration(time.Minute),
			WriteTimeout:      new(ptypes.Duration(5 * time.Second)),
		}, newSharedWindow(), blocks(100))
		<-r.done

		require.ErrorIs(t, r.err, os.ErrDeadlineExceeded)
		assert.Less(t, r.ended, time.Minute)
	})
}

func TestWriteStallTimeout_slowlyReadResponse(t *testing.T) {
	testCases := []struct {
		desc    string
		handler func(rw http.ResponseWriter) error
	}{
		{
			desc:    "many writes",
			handler: blocks(100),
		},
		{
			desc: "one large write",
			handler: func(rw http.ResponseWriter) error {
				n, err := rw.Write(make([]byte, 100*block))
				if n != 100*block {
					return io.ErrShortWrite
				}
				return err
			},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := serve(t.Context(), t, stallTimeout(5*time.Second), newSharedWindow(), test.handler)
				for !r.isDone() {
					time.Sleep(4 * time.Second)
					r.writer.read(block)
					synctest.Wait()
				}

				require.NoError(t, r.err)
				assert.False(t, r.aborted)
				assert.Greater(t, r.ended, 5*time.Minute)
			})
		})
	}
}

func TestWriteStallTimeout_slowBackend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := serve(t.Context(), t, stallTimeout(5*time.Second), newSharedWindow(), func(rw http.ResponseWriter) error {
			for range 3 {
				time.Sleep(time.Hour)
				if err := blocks(1)(rw); err != nil {
					return err
				}
			}
			return nil
		})
		<-r.done

		require.NoError(t, r.err)
		assert.False(t, r.aborted)
	})
}

func TestWriteStallTimeout_cutResponseStaysCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		window := newSharedWindow()
		r := serve(t.Context(), t, stallTimeout(5*time.Second), window, func(rw http.ResponseWriter) error {
			if err := blocks(100)(rw); err == nil {
				return nil
			}

			// The client reads again, but part of the response is missing.
			if err := http.NewResponseController(rw).SetWriteDeadline(time.Time{}); err != nil {
				return err
			}
			time.AfterFunc(time.Second, func() { window.release(windowSize) })
			return blocks(1)(rw)
		})
		<-r.done

		require.ErrorIs(t, r.err, os.ErrDeadlineExceeded)
		assert.True(t, r.aborted)
	})
}

func TestWriteStallTimeout_upgradeRequest(t *testing.T) {
	handler, err := WrapHandler(stallTimeout(5 * time.Second))(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		assert.IsType(t, &httptest.ResponseRecorder{}, rw)
	}))
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func TestContendedWriteStallTimeout_holderIsCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := AddClientConnOnContext(t.Context())
		window := newSharedWindow()

		unread := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(100))
		time.Sleep(time.Hour)
		require.False(t, unread.isDone())

		needed := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(1))
		<-needed.done
		<-unread.done

		require.NoError(t, needed.err)
		assert.Equal(t, 3*time.Second, needed.ended)
		require.ErrorIs(t, unread.err, os.ErrDeadlineExceeded)
		assert.True(t, unread.aborted)
		assert.Empty(t, ctx.Value(clientConnKey{}).(*clientConn).responses)
	})
}

// The client takes a moment to give back the window: the responses still waiting are not to blame meanwhile.
func TestContendedWriteStallTimeout_onlyHolderIsCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := AddClientConnOnContext(t.Context())
		window := newSharedWindow()
		window.resetDelay = 500 * time.Millisecond

		unread := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(100))

		var needed []*response
		for range 4 {
			time.Sleep(10 * time.Millisecond)
			needed = append(needed, serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(1)))
		}

		<-unread.done
		assert.True(t, unread.aborted)
		for _, r := range needed {
			<-r.done
			require.NoError(t, r.err)
			assert.Less(t, r.ended, 4*time.Second)
		}
	})
}

func TestContendedWriteStallTimeout_longestBlockedIsCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := AddClientConnOnContext(t.Context())
		window := newSharedWindow()
		window.resetDelay = 500 * time.Millisecond

		// It has sent as much as a response holding the window would, but gets blocked after it.
		other := serve(ctx, t, contendedTimeout(3*time.Second), window, func(rw http.ResponseWriter) error {
			if err := blocks(2)(rw); err != nil {
				return err
			}
			time.Sleep(time.Minute)
			return blocks(1)(rw)
		})
		unread := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(100))
		time.Sleep(time.Hour)

		var needed []*response
		for range 2 {
			time.Sleep(10 * time.Millisecond)
			needed = append(needed, serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(1)))
		}

		<-unread.done
		assert.True(t, unread.aborted)
		for _, r := range append(needed, other) {
			<-r.done
			require.NoError(t, r.err)
			assert.False(t, r.aborted)
		}
	})
}

// The timeout counts from when the client last took data from the connection, and not from a later check.
func TestContendedWriteStallTimeout_countsFromProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := AddClientConnOnContext(t.Context())
		window, otherWindow := newSharedWindow(), newSharedWindow()

		serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(100))
		other := serve(ctx, t, contendedTimeout(3*time.Second), otherWindow, blocks(9))
		needed := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(1))

		time.Sleep(100 * time.Millisecond)
		other.writer.read(block)
		<-other.done
		<-needed.done

		require.NoError(t, needed.err)
		assert.Equal(t, 3100*time.Millisecond, needed.ended)
	})
}

// A small write may only have been buffered, which does not show that the client is reading.
func TestContendedWriteStallTimeout_bufferedWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := AddClientConnOnContext(t.Context())
		window := newSharedWindow()

		serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(100))
		small := serve(ctx, t, contendedTimeout(3*time.Second), newSharedWindow(), func(rw http.ResponseWriter) error {
			for range 100 {
				time.Sleep(100 * time.Millisecond)
				if _, err := rw.Write(make([]byte, 100)); err != nil {
					return err
				}
			}
			return nil
		})
		needed := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(1))
		<-needed.done
		<-small.done

		require.NoError(t, needed.err)
		assert.Equal(t, 3*time.Second, needed.ended)
	})
}

func TestContendedWriteStallTimeout_nothingToCut(t *testing.T) {
	contended := contendedTimeout(3 * time.Second)

	testCases := []struct {
		desc string
		// start returns the responses expected to be left waiting for the client.
		start func(ctx context.Context, t *testing.T, window *sharedWindow) []*response
	}{
		{
			desc: "two paused responses, each stopped by its own stream window",
			start: func(ctx context.Context, t *testing.T, window *sharedWindow) []*response {
				t.Helper()

				return []*response{serve(ctx, t, contended, window, blocks(100)), serve(ctx, t, contended, newSharedWindow(), blocks(100))}
			},
		},
		{
			desc: "window held by a response entirely sent",
			start: func(ctx context.Context, t *testing.T, window *sharedWindow) []*response {
				t.Helper()

				<-serve(ctx, t, contended, window, blocks(8)).done
				return []*response{serve(ctx, t, contended, window, blocks(1)), serve(ctx, t, contended, window, blocks(1))}
			},
		},
		{
			desc: "window held by a response without the option",
			start: func(ctx context.Context, t *testing.T, window *sharedWindow) []*response {
				t.Helper()

				first := serve(ctx, t, stallTimeout(24*time.Hour), window, blocks(100))
				return []*response{first, serve(ctx, t, contended, window, blocks(1))}
			},
		},
		{
			desc: "window held by a response of another connection",
			start: func(ctx context.Context, t *testing.T, window *sharedWindow) []*response {
				t.Helper()

				first := serve(AddClientConnOnContext(ctx), t, contended, window, blocks(100))
				return []*response{first, serve(ctx, t, contended, window, blocks(1))}
			},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				window := newSharedWindow()
				responses := test.start(AddClientConnOnContext(t.Context()), t, window)
				time.Sleep(time.Hour)

				for _, r := range responses {
					assert.False(t, r.isDone())
				}
				finish(t, responses...)
			})
		})
	}
}

// While the client takes data from another response, it is not stuck.
func TestContendedWriteStallTimeout_connectionInUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := AddClientConnOnContext(t.Context())
		window := newSharedWindow()

		unread := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(100))
		needed := serve(ctx, t, contendedTimeout(3*time.Second), window, blocks(1))
		read := serve(ctx, t, contendedTimeout(3*time.Second), newSharedWindow(), blocks(100))
		for !read.isDone() {
			time.Sleep(time.Second)
			read.writer.read(block)
			synctest.Wait()
		}

		require.NoError(t, read.err)
		assert.False(t, unread.isDone())
		assert.False(t, needed.isDone())
		finish(t, unread, needed)
	})
}

func TestWriteStallTimeout_unreadResponseOverHTTP(t *testing.T) {
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()

			writeErr := make(chan error, 1)
			handler, err := WrapHandler(stallTimeout(500 * time.Millisecond))(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				writeErr <- blocks(1 << 20)(rw)
			}))
			require.NoError(t, err)

			ts := httptest.NewUnstartedServer(handler)
			ts.EnableHTTP2 = protocol == "HTTP/2.0"
			ts.StartTLS()
			t.Cleanup(ts.Close)

			res, err := ts.Client().Get(ts.URL)
			require.NoError(t, err)
			t.Cleanup(func() { _ = res.Body.Close() })
			require.Equal(t, protocol, res.Proto)

			select {
			case err := <-writeErr:
				require.Error(t, err)
			case <-time.After(10 * time.Second):
				t.Fatal("the response was never cut off")
			}

			// What was sent before is still readable, and the response does not look complete.
			_, err = io.Copy(io.Discard, res.Body)
			require.Error(t, err)
		})
	}
}
