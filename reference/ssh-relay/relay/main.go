// ssh-relay: a transparent TCP relay that records an SSH key exchange.
//
// Some SSH implementations, Dropbear among them, neither log the negotiated
// key exchange method nor let it be configured. pqlitmus places this relay
// between such a peer and the application under test. It copies every byte
// unchanged in both directions and reads the parts of the protocol that are
// sent in clear text before the first NEWKEYS message: the identification
// strings and both KEXINIT proposals. It never touches the key exchange
// itself and holds no keys.
//
// Usage:
//
//	ssh-relay client HOST:PORT -- CLIENT-COMMAND...
//	    listen on a free local port, run the client command with "{port}" in
//	    its arguments replaced by that port, relay its one connection to
//	    HOST:PORT
//	ssh-relay server :PORT -- SERVER-COMMAND...
//	    start the server command with "{port}" replaced by a free local
//	    port, accept one connection on :PORT and relay it to the server
//
// When the connection has ended and the command has exited (the server is
// stopped), it prints one JSON object on stdout:
//
//	{"client_version": "...", "server_version": "...",
//	 "client_kex": [...], "server_kex": [...],
//	 "client_newkeys": true, "server_newkeys": true,
//	 "client_bytes_after_newkeys": 123, "server_bytes_after_newkeys": 456,
//	 "command_exit": 1, "command_output": "...", "error": ""}
//
// The negotiated method follows from the two lists (RFC 4253, section 7.1):
// the first method on the client's list that the server also offers.
// command_output holds the last lines the command wrote (both streams).
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	msgKexInit = 20
	msgNewKeys = 21
	// RFC 4253, section 6.1: implementations must accept packets of up to
	// 35000 bytes; anything far larger before NEWKEYS is not SSH.
	maxPacket = 256 * 1024
)

// side is what the relay learned from one direction of the connection.
type side struct {
	Version           string
	Kex               []string
	NewKeys           bool
	BytesAfterNewKeys int64
	Err               string
}

type report struct {
	ClientVersion           string   `json:"client_version"`
	ServerVersion           string   `json:"server_version"`
	ClientKex               []string `json:"client_kex"`
	ServerKex               []string `json:"server_kex"`
	ClientNewKeys           bool     `json:"client_newkeys"`
	ServerNewKeys           bool     `json:"server_newkeys"`
	ClientBytesAfterNewKeys int64    `json:"client_bytes_after_newkeys"`
	ServerBytesAfterNewKeys int64    `json:"server_bytes_after_newkeys"`
	CommandExit             int      `json:"command_exit"`
	CommandOutput           string   `json:"command_output"`
	Error                   string   `json:"error,omitempty"`
}

// watch copies src to dst unchanged while parsing the clear-text start of
// the SSH stream, then keeps copying and counts the remaining bytes.
func watch(dst io.Writer, src io.Reader, s *side) {
	r := bufio.NewReaderSize(io.TeeReader(src, dst), 64*1024)
	if err := parse(r, s); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		s.Err = err.Error()
	}
	// The tee forwards everything that is read, parsed or not.
	n, _ := io.Copy(io.Discard, r)
	if s.NewKeys {
		s.BytesAfterNewKeys += n
	}
}

func parse(r *bufio.Reader, s *side) error {
	// Identification string; RFC 4253 allows other lines before it.
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "SSH-") {
			s.Version = strings.TrimRight(line, "\r\n")
			break
		}
	}
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(header[:4])
		if length < 5 || length > maxPacket {
			return fmt.Errorf("implausible packet length %d before NEWKEYS", length)
		}
		body := make([]byte, length-1)
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		padding := int(header[4])
		if padding >= len(body) {
			return fmt.Errorf("implausible padding length %d", padding)
		}
		payload := body[:len(body)-padding]
		switch payload[0] {
		case msgKexInit:
			if s.Kex == nil {
				kex, err := kexList(payload)
				if err != nil {
					return err
				}
				s.Kex = kex
			}
		case msgNewKeys:
			s.NewKeys = true
			// Everything after this is encrypted; the caller counts it.
			s.BytesAfterNewKeys = int64(r.Buffered())
			_, err := r.Discard(r.Buffered())
			return err
		}
	}
}

// kexList returns the first name-list of a KEXINIT payload: byte 20, a
// 16-byte cookie, then kex_algorithms (RFC 4253, section 7.1).
func kexList(payload []byte) ([]string, error) {
	if len(payload) < 21 {
		return nil, errors.New("short KEXINIT")
	}
	n := binary.BigEndian.Uint32(payload[17:21])
	if int(n) > len(payload)-21 {
		return nil, errors.New("malformed KEXINIT")
	}
	return strings.Split(string(payload[21:21+n]), ","), nil
}

// relay connects client and server and returns when both directions ended.
func relay(client io.ReadWriter, server net.Conn, closeClient func()) report {
	var c2s, s2c side
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		watch(server, client, &c2s)
		if tc, ok := server.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		watch(client, server, &s2c)
		closeClient()
	}()
	wg.Wait()
	rep := report{
		ClientVersion: c2s.Version, ServerVersion: s2c.Version,
		ClientKex: c2s.Kex, ServerKex: s2c.Kex,
		ClientNewKeys: c2s.NewKeys, ServerNewKeys: s2c.NewKeys,
		ClientBytesAfterNewKeys: c2s.BytesAfterNewKeys,
		ServerBytesAfterNewKeys: s2c.BytesAfterNewKeys,
	}
	rep.Error = strings.Trim(c2s.Err+"; "+s2c.Err, "; ")
	return rep
}

const (
	// Whole probe; pqlitmus gives up on the container a little later.
	timeout = 25 * time.Second
	// Lines of command output kept in the report.
	outputLines = 60
)

func freePort() (net.Listener, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return ln, port, nil
}

func command(args []string, port string, out *bytes.Buffer) *exec.Cmd {
	expanded := make([]string, len(args))
	for i, a := range args {
		expanded[i] = strings.ReplaceAll(a, "{port}", port)
	}
	cmd := exec.Command(expanded[0], expanded[1:]...)
	// The command reads the relay's standard input, so that a wrapper can
	// answer a client's prompt (PuTTY's host key question).
	cmd.Stdin = os.Stdin
	cmd.Stdout, cmd.Stderr = out, out
	return cmd
}

func tail(b *bytes.Buffer) string {
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) > outputLines {
		lines = lines[len(lines)-outputLines:]
	}
	return strings.Join(lines, "\n")
}

func exitCode(err error) int {
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exitErr):
		return exitErr.ExitCode()
	default:
		return -1
	}
}

func accept(ln net.Listener, deadline time.Time) (net.Conn, error) {
	if tl, ok := ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(deadline)
	}
	conn, err := ln.Accept()
	if err == nil {
		_ = conn.SetDeadline(deadline)
	}
	return conn, err
}

func closeWrite(c net.Conn) func() {
	return func() {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
}

// runClient relays the client command's one connection to target.
func runClient(target string, args []string) report {
	deadline := time.Now().Add(timeout)
	ln, port, err := freePort()
	if err != nil {
		return report{Error: err.Error(), CommandExit: -1}
	}
	var out bytes.Buffer
	cmd := command(args, port, &out)
	if err := cmd.Start(); err != nil {
		return report{Error: err.Error(), CommandExit: -1}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var rep report
	client, err := accept(ln, deadline)
	ln.Close()
	if err == nil {
		var server net.Conn
		server, err = net.DialTimeout("tcp", target, time.Until(deadline))
		if err == nil {
			_ = server.SetDeadline(deadline)
			rep = relay(client, server, closeWrite(client))
			server.Close()
		}
		client.Close()
	}
	if err != nil {
		rep.Error = err.Error()
	}
	select {
	case err := <-done:
		rep.CommandExit = exitCode(err)
	case <-time.After(time.Until(deadline)):
		_ = cmd.Process.Kill()
		<-done
		rep.CommandExit = -1
		rep.Error = strings.TrimPrefix(rep.Error+"; the client command did not exit", "; ")
	}
	rep.CommandOutput = tail(&out)
	return rep
}

// runServer starts the server command and relays one connection to it.
func runServer(listen string, args []string) report {
	deadline := time.Now().Add(timeout)
	probe, port, err := freePort()
	if err != nil {
		return report{Error: err.Error(), CommandExit: -1}
	}
	probe.Close() // the server binds the port itself
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return report{Error: err.Error(), CommandExit: -1}
	}
	var out bytes.Buffer
	cmd := command(args, port, &out)
	if err := cmd.Start(); err != nil {
		return report{Error: err.Error(), CommandExit: -1}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// Readiness marker for pqlitmus, on stderr so stdout stays one JSON line.
	fmt.Fprintf(os.Stderr, "ssh-relay: listening on %s\n", listen)
	var rep report
	client, err := accept(ln, deadline)
	ln.Close()
	if err == nil {
		var server net.Conn
		// The server may still be starting: retry for a few seconds.
		for i := 0; i < 50; i++ {
			server, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second)
			if err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err == nil {
			_ = server.SetDeadline(deadline)
			rep = relay(client, server, closeWrite(client))
			server.Close()
		}
		client.Close()
	}
	if err != nil {
		rep.Error = err.Error()
	}
	// Give the server a moment to log the end of the session, then stop it.
	select {
	case err := <-done:
		rep.CommandExit = exitCode(err)
	case <-time.After(time.Second):
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		rep.CommandExit = 0 // stopped by the relay, not failed
	}
	rep.CommandOutput = tail(&out)
	return rep
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ssh-relay client HOST:PORT -- COMMAND... | ssh-relay server :PORT -- COMMAND...")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 5 || os.Args[3] != "--" {
		usage()
	}
	var rep report
	switch os.Args[1] {
	case "client":
		rep = runClient(os.Args[2], os.Args[4:])
	case "server":
		rep = runServer(os.Args[2], os.Args[4:])
	default:
		usage()
	}
	out, _ := json.Marshal(rep)
	fmt.Println(string(out))
}
