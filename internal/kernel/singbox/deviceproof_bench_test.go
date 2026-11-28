package singbox

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/deviceproof"
)

// Forwarding cost of the handshake device proof, measured through a real
// sing-box Trojan-over-TLS inbound on loopback.
//
// Run with:  go test ./internal/kernel/singbox -run '^$' -bench DeviceProof -benchtime 3s
//
// Three cases matter:
//   - off:             the baseline, feature disabled;
//   - enforce + proof: an upgraded client on an enforcing node;
//   - report, no proof: an old client on a node in report mode. This is the
//     only case where the connection handed to the proxy protocol is wrapped
//     (to give back the bytes read while looking for a proof).
//
// Loopback numbers are CPU-bound, so they overstate any difference compared
// with a real network link; they are for comparing the cases with each other.

// startTarget runs the far end: the first byte picks the direction.
// 'u' = upload test, discard everything; 'd' = download test, send zeros.
func startTarget(tb testing.TB) *net.TCPAddr {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var cmd [1]byte
				if _, err := io.ReadFull(c, cmd[:]); err != nil {
					return
				}
				if cmd[0] == 'd' {
					buf := make([]byte, 256<<10)
					for {
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				}
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

// open dials the node, optionally proves the device, and asks Trojan to
// connect to target with the given direction byte.
func (n *e2eNode) open(tb testing.TB, target *net.TCPAddr, withProof bool, dir byte) *tls.Conn {
	tb.Helper()
	conn, err := tls.Dial("tcp", n.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		tb.Fatalf("tls dial: %v", err)
	}
	var out []byte
	if withProof {
		out = append(out, n.validProof(tb)(conn)...)
	}
	out = append(out, trojanRequest(e2ePassword, target)...)
	out = append(out, dir)
	if _, err := conn.Write(out); err != nil {
		tb.Fatalf("write request: %v", err)
	}
	return conn
}

type benchCase struct {
	name      string
	mode      string
	withProof bool
}

var benchCases = []benchCase{
	{"off", "off", false},
	{"enforce+proof", "enforce", true},
	{"report,no-proof", "report", false},
}

const benchChunk = 256 << 10

func BenchmarkDeviceProofUpload(b *testing.B) {
	for _, c := range benchCases {
		b.Run(c.name, func(b *testing.B) {
			n := startE2ENode(b, c.mode)
			conn := n.open(b, startTarget(b), c.withProof, 'u')
			defer conn.Close()
			buf := make([]byte, benchChunk)
			b.SetBytes(benchChunk)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := conn.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkDeviceProofDownload(b *testing.B) {
	for _, c := range benchCases {
		b.Run(c.name, func(b *testing.B) {
			n := startE2ENode(b, c.mode)
			conn := n.open(b, startTarget(b), c.withProof, 'd')
			defer conn.Close()
			buf := make([]byte, benchChunk)
			b.SetBytes(benchChunk)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := io.ReadFull(conn, buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// One iteration = one complete new connection: TCP + TLS handshake, the
// proof (if any), the Trojan request, and the first byte back from the
// target. This is where the proof's whole cost sits.
func BenchmarkDeviceProofNewConnection(b *testing.B) {
	for _, c := range benchCases {
		b.Run(c.name, func(b *testing.B) {
			n := startE2ENode(b, c.mode)
			target := startTarget(b)
			one := make([]byte, 1)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				conn := n.open(b, target, c.withProof, 'd')
				conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(conn, one); err != nil {
					b.Fatalf("first byte: %v", err)
				}
				conn.Close()
			}
		})
	}
}

// proofSigner is how a real client behaves: the device key certifies the
// in-memory key once (every ten minutes in production), and each connection
// then costs only one Ed25519 signature. validProof, used by the tests above,
// issues a fresh certificate per connection, which a client never does.
func (n *e2eNode) proofSigner(tb testing.TB) func(*tls.Conn) []byte {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	cert, err := deviceproof.IssueCert(n.device, n.dkid, e2eSession, pub, time.Now(), 10*time.Minute)
	if err != nil {
		tb.Fatal(err)
	}
	return func(conn *tls.Conn) []byte {
		state := conn.ConnectionState()
		exporter, err := state.ExportKeyingMaterial(deviceproof.ExporterLabel, nil, deviceproof.ExporterLen)
		if err != nil {
			tb.Fatal(err)
		}
		p, err := deviceproof.BuildPreamble(cert, priv, e2eNodeID, exporter, time.Now())
		if err != nil {
			tb.Fatal(err)
		}
		return p
	}
}

func (n *e2eNode) connectOnce(tb testing.TB, target *net.TCPAddr, proof func(*tls.Conn) []byte) error {
	conn, err := tls.Dial("tcp", n.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	defer conn.Close()
	var out []byte
	if proof != nil {
		out = append(out, proof(conn)...)
	}
	out = append(out, trojanRequest(e2ePassword, target)...)
	out = append(out, 'd')
	if _, err := conn.Write(out); err != nil {
		return err
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err = io.ReadFull(conn, make([]byte, 1))
	return err
}

// Many clients connecting at once: how many complete new connections per
// second the node gets through. ns/op here is wall time divided by
// connections, so 1e9/ns/op is connections per second.
func BenchmarkDeviceProofConnectStorm(b *testing.B) {
	for _, c := range []benchCase{{"off", "off", false}, {"enforce+proof", "enforce", true}} {
		b.Run(c.name, func(b *testing.B) {
			n := startE2ENode(b, c.mode)
			target := startTarget(b)
			var proof func(*tls.Conn) []byte
			if c.withProof {
				proof = n.proofSigner(b)
			}
			b.SetParallelism(8) // 8 × GOMAXPROCS clients
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if err := n.connectOnce(b, target, proof); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}

// The same thing one at a time, with the realistic signer: the per-connection
// cost of the proof on its own.
func BenchmarkDeviceProofConnectSerial(b *testing.B) {
	for _, c := range []benchCase{{"off", "off", false}, {"enforce+proof", "enforce", true}} {
		b.Run(c.name, func(b *testing.B) {
			n := startE2ENode(b, c.mode)
			target := startTarget(b)
			var proof func(*tls.Conn) []byte
			if c.withProof {
				proof = n.proofSigner(b)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := n.connectOnce(b, target, proof); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
