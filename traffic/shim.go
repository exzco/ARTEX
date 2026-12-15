package traffic

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Attribution identifies the caller context attached to proxied agent traffic.
type Attribution struct {
	TaskID    string `json:"task_id,omitempty"`
	IntentID  int64  `json:"intent_id,omitempty"`
	AgentRole string `json:"agent_role,omitempty"`
	ConvID    int64  `json:"conv_id,omitempty"`
}

// Shim is an ephemeral per-run loopback listener (127.0.0.1:<port>) that forwards
// TCP connections straight into the Traffic MITM proxy while associating every
// accepted upstream connection with an unforgeable Attribution.
type Shim struct {
	t      *Traffic
	attr   Attribution
	ln     net.Listener
	addr   string
	closed chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
}

// Addr returns the HTTP proxy URL (http://127.0.0.1:<port>) for this shim.
func (s *Shim) Addr() string {
	if s == nil {
		return ""
	}
	return "http://" + s.addr
}

// Close stops accepting new connections and waits briefly for active relays to drain.
func (s *Shim) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.once.Do(func() {
		close(s.closed)
		if s.ln != nil {
			err = s.ln.Close()
		}
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	return err
}

// StartShim launches a lightweight loopback proxy endpoint bound to attr.
func (t *Traffic) StartShim(attr Attribution) (*Shim, error) {
	if t == nil {
		return nil, errors.New("traffic proxy not initialized")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Shim{
		t:      t,
		attr:   attr,
		ln:     ln,
		addr:   ln.Addr().String(),
		closed: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *Shim) trackConn(c net.Conn) func() {
	s.mu.Lock()
	select {
	case <-s.closed:
		s.mu.Unlock()
		_ = c.Close()
		return func() {}
	default:
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}
}

func (t *Traffic) dialAddr() string {
	a := strings.TrimSpace(t.addr)
	if strings.HasPrefix(a, ":") {
		return "127.0.0.1" + a
	}
	if strings.HasPrefix(a, "0.0.0.0:") {
		return "127.0.0.1:" + strings.TrimPrefix(a, "0.0.0.0:")
	}
	return a
}

func (s *Shim) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(client net.Conn) {
			defer s.wg.Done()
			s.relay(client)
		}(c)
	}
}

func (s *Shim) relay(client net.Conn) {
	untrackClient := s.trackConn(client)
	defer func() {
		untrackClient()
		_ = client.Close()
	}()
	up, err := net.DialTimeout("tcp", s.t.dialAddr(), 5*time.Second)
	if err != nil {
		return
	}
	untrackUp := s.trackConn(up)
	localKey := up.LocalAddr().String()
	s.t.connAttr.Store(localKey, s.attr)
	// Do not delete localKey synchronously right as up.Close() returns: let
	// ClientDisconnected remove it once go-mitmproxy finishes reading, with a
	// fallback cleanup timer if the connection never reached ClientDisconnected.
	defer func() {
		untrackUp()
		_ = up.Close()
		time.AfterFunc(5*time.Second, func() {
			s.t.connAttr.Delete(localKey)
		})
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}
	go pipe(up, client)
	go pipe(client, up)
	wg.Wait()
}
