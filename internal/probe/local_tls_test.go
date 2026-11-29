package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLocalTLSCaptureObservesClientHelloWithoutTrustingCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	capture, err := StartLocalTLSCapture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	if !strings.HasPrefix(capture.Addr(), "127.0.0.1:") {
		t.Fatalf("unexpected listener %q", capture.Addr())
	}
	clientDone := make(chan error, 1)
	go func() {
		conn, err := net.DialTimeout("tcp", capture.Addr(), time.Second)
		if err != nil {
			clientDone <- err
			return
		}
		defer conn.Close()
		// A valid ClientHello is sent before any server certificate is accepted.
		client := tls.Client(conn, &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12})
		clientDone <- client.HandshakeContext(ctx)
	}()
	result, err := capture.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if result.JA3 == "" || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(result.JA3Hash) {
		t.Fatalf("missing JA3 diagnostic: %+v", result)
	}
	if err := <-clientDone; err == nil {
		t.Fatal("capture must not claim or complete a TLS handshake")
	}
	second, err := capture.Wait()
	if err != nil || second != result {
		t.Fatalf("Wait did not return same result: %+v, %v", second, err)
	}
}

func TestLocalTLSCaptureContextDeadlineAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	capture, err := StartLocalTLSCapture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = capture.Wait(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline expected, got %v", err)
	}
	_ = capture.Close()

	capture, err = StartLocalTLSCapture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", capture.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A stalled 64 KiB record must not prevent Close from releasing the reader.
	_, _ = conn.Write([]byte{22, 3, 3, 255, 255, 1})
	_ = capture.Close()
	_ = capture.Close()
	finished := make(chan error, 1)
	go func() { _, err := capture.Wait(); finished <- err }()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation expected, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel active read")
	}
}

func TestLocalTLSCaptureRejectsMalformedRecordsAndLimitsConnections(t *testing.T) {
	capture, err := StartLocalTLSCapture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	for i := 0; i < localTLSMaxConnections; i++ {
		conn, err := net.DialTimeout("tcp", capture.Addr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte{22, 3, 3, 0, 1, 0}) // too short to be a ClientHello
		_ = conn.Close()
	}
	if _, err := capture.Wait(); !errors.Is(err, ErrLocalTLSInvalidHello) {
		t.Fatalf("invalid hello expected, got %v", err)
	}
}

func TestLocalTLSCaptureRejectsAlreadyCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := StartLocalTLSCapture(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context expected, got %v", err)
	}
}
