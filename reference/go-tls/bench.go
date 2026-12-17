package main

// -bench N (client mode): handshake cost of the application as a server.
//
// Runs N full TLS handshakes one after another, each on a new TCP
// connection and without session resumption, and prints one JSON object:
// the group of the handshakes, the median and 95th percentile time from
// starting the TCP connection to a completed handshake, and the bytes the
// client wrote and read up to the end of its handshake. The bytes read are
// the server's whole handshake flight (ServerHello to Finished, plus a
// HelloRetryRequest round if there was one); TLS 1.3 session tickets come
// after the client's Finished and are not counted.
//
// The timings include the network of the test (a local Docker network)
// and the CPU of the machine running it, so they are comparable between
// runs on the same kind of machine, not absolute figures for production.

import (
	"crypto/tls"
	"net"
	"sort"
	"sync/atomic"
	"time"
)

type benchResult struct {
	Peer         string  `json:"peer"`
	OK           bool    `json:"ok"`
	Version      string  `json:"version,omitempty"`
	Group        string  `json:"group,omitempty"`
	Handshakes   int     `json:"handshakes"`
	MedianMS     float64 `json:"median_ms"`
	P95MS        float64 `json:"p95_ms"`
	BytesRead    int64   `json:"bytes_read"`
	BytesWritten int64   `json:"bytes_written"`
	HRR          bool    `json:"hello_retry_request"`
	Error        string  `json:"error,omitempty"`
}

type countingConn struct {
	net.Conn
	read, written atomic.Int64
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.written.Add(int64(n))
	return n, err
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(p*float64(len(sorted)-1) + 0.5)
	return sorted[i]
}

func runBench(address string, cfg *tls.Config, n int, timeout time.Duration, peer string) benchResult {
	res := benchResult{Peer: peer}
	cfg = cfg.Clone()
	cfg.ClientSessionCache = nil // every handshake is a full one
	var times []float64
	for i := 0; i < n; i++ {
		start := time.Now()
		raw, err := net.DialTimeout("tcp", address, timeout)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		cc := &countingConn{Conn: raw}
		_ = raw.SetDeadline(time.Now().Add(timeout))
		conn := tls.Client(cc, cfg)
		err = conn.Handshake()
		elapsed := time.Since(start)
		if err != nil {
			_ = conn.Close()
			res.Error = err.Error()
			return res
		}
		state := conn.ConnectionState()
		if i == 0 {
			res.Version = versionName(state.Version)
			res.Group = groupName(state.CurveID)
			res.HRR = state.HelloRetryRequest
			res.BytesRead = cc.read.Load()
			res.BytesWritten = cc.written.Load()
		}
		_ = conn.Close()
		times = append(times, float64(elapsed.Microseconds())/1000)
	}
	sort.Float64s(times)
	res.OK = true
	res.Handshakes = len(times)
	res.MedianMS = percentile(times, 0.5)
	res.P95MS = percentile(times, 0.95)
	return res
}
