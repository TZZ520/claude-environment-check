package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// LocalTLSResult describes the ClientHello sent by a browser to this machine.
// JA3 uses MD5 only because that is part of the diagnostic format; neither
// value authenticates a client or represents its fingerprint to other hosts.
type LocalTLSResult struct {
	JA3     string `json:"ja3"`
	JA3Hash string `json:"ja3_hash"`
}

var (
	ErrLocalTLSInvalidHello = errors.New("本机连接未提供可解析的 TLS ClientHello")
	ErrLocalTLSClosed       = errors.New("本机 TLS 观察已关闭")
)

const (
	localTLSMaxRecord      = 65535
	localTLSMaxConnections = 4
	localTLSMaxWait        = 8 * time.Second
)

// LocalTLSCapture owns a short-lived, single-result loopback listener.
// It does not complete a TLS handshake or install/trust a certificate.
type LocalTLSCapture struct {
	listener *net.TCPListener
	cancel   context.CancelFunc
	done     chan struct{}
	result   LocalTLSResult
	err      error
	close    sync.Once
}

// StartLocalTLSCapture binds an unpredictable IPv4 loopback port and starts
// waiting for a browser ClientHello. No network interface is exposed externally.
// The capture ends on the first valid hello, cancellation, or an 8-second limit.
func StartLocalTLSCapture(parent context.Context) (*LocalTLSCapture, error) {
	if parent == nil {
		return nil, errors.New("TLS 捕获需要上下文")
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, localTLSMaxWait)
	c := &LocalTLSCapture{listener: ln, cancel: cancel, done: make(chan struct{})}
	go c.capture(ctx)
	return c, nil
}

// Addr returns a 127.0.0.1:port address suitable for a one-shot browser fetch.
func (c *LocalTLSCapture) Addr() string { return c.listener.Addr().String() }

// Wait returns the same terminal result to every caller and is unblocked by Close.
func (c *LocalTLSCapture) Wait() (LocalTLSResult, error) {
	<-c.done
	return c.result, c.err
}

// Close immediately ends the listener and any active read. It is idempotent.
func (c *LocalTLSCapture) Close() error {
	c.close.Do(func() { c.cancel(); _ = c.listener.Close() })
	return nil
}

func (c *LocalTLSCapture) capture(ctx context.Context) {
	defer close(c.done)
	defer c.Close()
	stopListener := context.AfterFunc(ctx, func() { _ = c.listener.Close() })
	defer stopListener()
	for n := 0; n < localTLSMaxConnections; n++ {
		conn, err := c.listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				c.err = ctx.Err()
			} else {
				c.err = err
			}
			return
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || remote.IP == nil || !remote.IP.IsLoopback() {
			_ = conn.Close()
			continue
		}
		result, err := readLocalClientHello(ctx, conn)
		_ = conn.Close()
		if err == nil {
			c.result = result
			return
		}
		if ctx.Err() != nil {
			c.err = ctx.Err()
			return
		}
	}
	c.err = ErrLocalTLSInvalidHello
}

func readLocalClientHello(ctx context.Context, conn net.Conn) (LocalTLSResult, error) {
	deadline := time.Now().Add(2 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(deadline)
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return LocalTLSResult{}, err
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if header[0] != 22 || header[1] != 3 || length < 42 || length > localTLSMaxRecord {
		return LocalTLSResult{}, ErrLocalTLSInvalidHello
	}
	payload := make([]byte, length)
	defer clear(payload) // ClientHello may contain SNI; retain only the JA3 result.
	if _, err := io.ReadFull(conn, payload); err != nil {
		return LocalTLSResult{}, err
	}
	fp := parseJA3(payload)
	if fp.JA3 == "" || fp.Hash == "" {
		return LocalTLSResult{}, ErrLocalTLSInvalidHello
	}
	return LocalTLSResult{JA3: fp.JA3, JA3Hash: fp.Hash}, nil
}
