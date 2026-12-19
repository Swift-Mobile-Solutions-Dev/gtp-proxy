// Package e2e runs the real gtp-proxy binary against simulated SGW and PGW
// peers on loopback.
//
// Addressing: the proxy owns 127.0.0.1; the SGW is 127.0.0.11 and the PGWs are
// 127.0.0.12 / 127.0.0.13. The proxy relays GTP-U to peers on port 2152, so
// each simulated peer also binds its GTP-U socket on port 2152.
package e2e

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const (
	sgwIP  = "127.0.0.11"
	pgwAIP = "127.0.0.12"
	pgwBIP = "127.0.0.13"

	imsiA = "001010123456789" // routed to pgw-a
	imsiB = "999990123456789" // routed to pgw-b
)

var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "gtp-proxy-e2e")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "gtp-proxy")
	out, err := exec.Command("go", "build", "-o", binPath, "../../cmd/gtp-proxy").CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// freePort returns a currently unused loopback port (UDP and TCP both free).
func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		p := u.LocalAddr().(*net.UDPAddr).Port
		u.Close()
		if l, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(p)); err == nil {
			l.Close()
			return p
		}
	}
	t.Fatal("no free port")
	return 0
}

// ports are the proxy's listener ports for one test.
type ports struct{ gtpc, gtpu, admin int }

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// proxy is a running gtp-proxy process.
type proxy struct {
	t       *testing.T
	cmd     *exec.Cmd
	cfgPath string
	ports   ports
	logs    *syncBuf
	addr    netip.AddrPort // GTP-C
}

// startProxy writes the config produced by cfg and runs the binary until the
// test ends. It returns once /readyz answers 200.
func startProxy(t *testing.T, cfg func(ports) string) *proxy {
	t.Helper()
	p := &proxy{t: t, logs: &syncBuf{}}
	p.ports = ports{gtpc: freePort(t), gtpu: freePort(t), admin: freePort(t)}
	p.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	p.writeConfig(cfg(p.ports))
	p.addr = netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", p.ports.gtpc))
	p.cmd = exec.Command(binPath, "-config", p.cfgPath)
	p.cmd.Stdout, p.cmd.Stderr = p.logs, p.logs
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = p.cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = p.cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("proxy logs:\n%s", p.logs.String())
		}
	})
	waitFor(t, "proxy ready", func() bool {
		select {
		case <-done:
			t.Fatalf("proxy exited early:\n%s", p.logs.String())
		default:
		}
		_, code, err := p.get("/readyz")
		return err == nil && code == 200
	})
	return p
}

func (p *proxy) writeConfig(yml string) {
	p.t.Helper()
	if err := os.WriteFile(p.cfgPath, []byte(yml), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

func (p *proxy) get(path string) (string, int, error) {
	c := http.Client{Timeout: time.Second}
	resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d%s", p.ports.admin, path))
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), resp.StatusCode, nil
}

// metric returns the value of an unlabelled or fully-specified series, e.g.
// `gtp_active_sessions`.
func (p *proxy) metric(series string) float64 {
	p.t.Helper()
	body, _, err := p.get("/metrics")
	if err != nil {
		p.t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(series) + ` (\S+)$`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return 0
	}
	v, _ := strconv.ParseFloat(m[1], 64)
	return v
}

// reload rewrites the config, sends SIGHUP and waits until it is active.
func (p *proxy) reload(yml string) {
	p.t.Helper()
	before := p.metric("gtp_config_last_reload_timestamp_seconds")
	p.writeConfig(yml)
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		p.t.Fatal(err)
	}
	waitFor(p.t, "config reload", func() bool {
		return p.metric("gtp_config_last_reload_timestamp_seconds") != before
	})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timeout waiting for %s", what)
}

// node is a simulated SGW or PGW with a GTP-C and a GTP-U socket.
type node struct {
	t   *testing.T
	ip  string
	c   *net.UDPConn
	u   *net.UDPConn
	ctl netip.AddrPort
}

func newNode(t *testing.T, ip string) *node {
	t.Helper()
	listen := func(port int) *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
		if err != nil {
			t.Fatalf("listen %s:%d: %v", ip, port, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	n := &node{t: t, ip: ip, c: listen(0), u: listen(2152)}
	n.ctl = n.c.LocalAddr().(*net.UDPAddr).AddrPort()
	return n
}

func (n *node) send(to netip.AddrPort, m message.Message) {
	n.t.Helper()
	b, err := message.Marshal(m)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := n.c.WriteToUDPAddrPort(b, to); err != nil {
		n.t.Fatal(err)
	}
}

// recv returns the next GTPv2-C message, ignoring Echo Requests.
func (n *node) recv() *message.Generic {
	n.t.Helper()
	for {
		g, ok := n.recvWithin(3 * time.Second)
		if !ok {
			n.t.Fatalf("%s: timeout waiting for GTPv2-C message", n.ip)
		}
		if g.Header.Type != message.MsgTypeEchoRequest {
			return g
		}
	}
}

// answerEcho waits for the proxy's next Echo Request and answers it with the
// given Recovery restart counter.
func (n *node) answerEcho(p *proxy, recovery uint8) {
	n.t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		g, ok := n.recvWithin(time.Second)
		if ok && g.Header.Type == message.MsgTypeEchoRequest {
			n.send(p.addr, message.NewEchoResponse(g.Header.SequenceNumber, ie.NewRecovery(recovery)))
			return
		}
	}
	n.t.Fatalf("%s: no Echo Request from proxy", n.ip)
}

func (n *node) recvWithin(d time.Duration) (*message.Generic, bool) {
	buf := make([]byte, 4096)
	_ = n.c.SetReadDeadline(time.Now().Add(d))
	l, _, err := n.c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil, false
	}
	g, err := message.ParseGeneric(buf[:l])
	if err != nil {
		n.t.Fatal(err)
	}
	return g, true
}

// sendGPDU sends a G-PDU from this node's GTP-U socket.
func (n *node) sendGPDU(to netip.AddrPort, teid uint32, payload string) {
	n.t.Helper()
	b := make([]byte, 8, 8+len(payload))
	b[0], b[1] = 0x30, 0xff
	binary.BigEndian.PutUint16(b[2:4], uint16(len(payload)))
	binary.BigEndian.PutUint32(b[4:8], teid)
	if _, err := n.u.WriteToUDPAddrPort(append(b, payload...), to); err != nil {
		n.t.Fatal(err)
	}
}

// recvGPDU waits for a G-PDU and returns its TEID and payload.
func (n *node) recvGPDU() (uint32, string) {
	n.t.Helper()
	buf := make([]byte, 2048)
	_ = n.u.SetReadDeadline(time.Now().Add(3 * time.Second))
	l, _, err := n.u.ReadFromUDPAddrPort(buf)
	if err != nil {
		n.t.Fatalf("%s: no G-PDU: %v", n.ip, err)
	}
	return binary.BigEndian.Uint32(buf[4:8]), string(buf[8:l])
}

func (n *node) uAddr(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(n.ip), port)
}
