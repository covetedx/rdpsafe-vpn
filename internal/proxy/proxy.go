package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type closeWriter interface {
	CloseWrite() error
}

func EnsureHostPort(rawHost, defaultPort string) (string, error) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", errors.New("empty host")
	}
	if host, port, err := net.SplitHostPort(rawHost); err == nil {
		if host == "" {
			return "", errors.New("empty host")
		}
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(host, port), nil
	}
	cleanHost := strings.Trim(rawHost, "[]")
	if cleanHost == "" {
		return "", errors.New("empty host")
	}
	return net.JoinHostPort(cleanHost, defaultPort), nil
}

func pipeBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func ServeSocks5Listener(ln net.Listener, getDial func() DialFunc) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			go handleSocks5(c, getDial())
		}
	}()
}

func ServeSocks5(listenAddr string, getDial func() DialFunc) (net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	ServeSocks5Listener(ln, getDial)
	return ln, nil
}

func handleSocks5(c net.Conn, dialFn DialFunc) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if dialFn == nil {
		_, _ = c.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	if req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(c, dlen[:]); err != nil {
			return
		}
		dbuf := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(c, dbuf); err != nil {
			return
		}
		host = string(dbuf)
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	_ = c.SetDeadline(time.Time{})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := dialFn(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = up.Close()
		return
	}
	pipeBidirectional(c, up)
}

func ServeHTTPListener(ln net.Listener, getDial func() DialFunc) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			go handleHTTP(c, getDial())
		}
	}()
}

func ServeHTTP(listenAddr string, getDial func() DialFunc) (net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	ServeHTTPListener(ln, getDial)
	return ln, nil
}

type multiReadConn struct {
	net.Conn
	r io.Reader
}

func (m *multiReadConn) Read(p []byte) (int, error) {
	return m.r.Read(p)
}

func (m *multiReadConn) CloseWrite() error {
	if cw, ok := m.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func handleHTTP(c net.Conn, dialFn DialFunc) {
	defer c.Close()
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if dialFn == nil {
		_, _ = c.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 29\r\n\r\nRDPSafe VPN is not connected."))
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		rawHost := req.Host
		if rawHost == "" {
			rawHost = req.URL.Host
		}
		target, err := EnsureHostPort(rawHost, "443")
		if err != nil {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		up, err := dialFn(ctx, "tcp", target)
		cancel()
		if err != nil {
			_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			_ = up.Close()
			return
		}
		pipeBidirectional(&multiReadConn{Conn: c, r: br}, up)
		return
	}

	rawHost := req.Host
	if rawHost == "" {
		rawHost = req.URL.Host
	}
	target, err := EnsureHostPort(rawHost, "80")
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true

	var firstReqBuf bytes.Buffer
	if err := req.Write(&firstReqBuf); err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := dialFn(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	pipeBidirectional(&multiReadConn{Conn: c, r: io.MultiReader(&firstReqBuf, br)}, up)
}
