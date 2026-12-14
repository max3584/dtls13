// Command pion-peer is the pion/dtls v4 side of the interop tests of
// crates/dtls13/tests/handshake/pion.rs (docs/DESIGN.md §9.5): a DTLS 1.3
// and 1.2 client or server over UDP on the loopback that echoes
// application data and reports what was negotiated on standard output.
//
// The test reads these lines:
//
//	listening 127.0.0.1:<port>   (server, once bound)
//	handshake version=<1.2|1.3> suite=<name> peer_certificates=<n>
//	echo <text>                  (client: the server's answer to a ping)
//	received <text>              (server: a record from the client)
//	key update done              (after Conn.UpdateKeys returned)
//	closed                       (the peer closed, or we did)
//	error <text>                 (and the exit status is 1)
//
// Certificates and keys are DER files (PKCS #8 for keys), as the fixtures
// of crates/dtls13/tests/cert/fixtures.
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/pion/dtls/v4"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/protocol"
)

type options struct {
	mode       string
	addr       string
	version    string
	curves     string
	suites     string
	certs      string
	key        string
	cas        string
	clientAuth string
	serverName string
	mtu        int
	keyUpdate  bool
	pings      int
}

func main() {
	var o options
	flag.StringVar(&o.mode, "mode", "client", "client or server")
	flag.StringVar(&o.addr, "addr", "127.0.0.1:0", "client: the server's address; server: the address to bind")
	flag.StringVar(&o.version, "version", "any", "1.3, 1.2 or any")
	flag.StringVar(&o.curves, "curves", "", "groups in preference order: X25519MLKEM768,X25519,P-256,P-384 (empty: pion's defaults)")
	flag.StringVar(&o.suites, "suites", "", "cipher suites by IANA name, comma separated (empty: pion's defaults)")
	flag.StringVar(&o.certs, "cert", "", "certificate chain: DER files, comma separated, leaf first")
	flag.StringVar(&o.key, "key", "", "private key: a PKCS #8 DER file")
	flag.StringVar(&o.cas, "ca", "", "trust anchors: DER files, comma separated")
	flag.StringVar(&o.clientAuth, "client-auth", "none", "server: none, optional or require")
	flag.StringVar(&o.serverName, "server-name", "localhost", "client: the name to verify and to send")
	flag.IntVar(&o.mtu, "mtu", 0, "the MTU (0: pion's default, 1200)")
	flag.BoolVar(&o.keyUpdate, "key-update", false, "DTLS 1.3: update the keys (requesting the peer's) after the first echo")
	flag.IntVar(&o.pings, "pings", 2, "client: the records to send and wait the echo of")
	flag.Parse()
	if err := run(o); err != nil {
		fmt.Printf("error %v\n", err)
		os.Exit(1)
	}
}

func run(o options) error {
	opts, err := common(o)
	if err != nil {
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", o.addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	switch o.mode {
	case "client":
		return client(ctx, o, addr, opts)
	case "server":
		return server(ctx, o, addr, opts)
	default:
		return fmt.Errorf("unknown mode %q", o.mode)
	}
}

// The options of both sides.
func common(o options) ([]dtls.Option, error) {
	var opts []dtls.Option
	switch o.version {
	case "1.3":
		opts = append(opts, dtls.WithMinVersion(protocol.Version1_3), dtls.WithMaxVersion(protocol.Version1_3))
	case "1.2":
		opts = append(opts, dtls.WithMinVersion(protocol.Version1_2), dtls.WithMaxVersion(protocol.Version1_2))
	case "any":
	default:
		return nil, fmt.Errorf("unknown version %q", o.version)
	}
	if o.curves != "" {
		var curves []elliptic.Curve
		for _, name := range strings.Split(o.curves, ",") {
			c, ok := map[string]elliptic.Curve{
				"X25519MLKEM768": elliptic.X25519MLKEM768,
				"X25519":         elliptic.X25519,
				"P-256":          elliptic.P256,
				"P-384":          elliptic.P384,
			}[name]
			if !ok {
				return nil, fmt.Errorf("unknown group %q", name)
			}
			curves = append(curves, c)
		}
		opts = append(opts, dtls.WithEllipticCurves(curves...))
	}
	if o.suites != "" {
		byName := map[string]cryptosuite.ID{}
		for _, id := range []cryptosuite.ID{
			cryptosuite.TLS_AES_128_GCM_SHA256,
			cryptosuite.TLS_AES_256_GCM_SHA384,
			cryptosuite.TLS_CHACHA20_POLY1305_SHA256,
			cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			cryptosuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		} {
			byName[id.String()] = id
		}
		var suites []cryptosuite.ID
		for _, name := range strings.Split(o.suites, ",") {
			id, ok := byName[name]
			if !ok {
				return nil, fmt.Errorf("unknown suite %q", name)
			}
			suites = append(suites, id)
		}
		opts = append(opts, dtls.WithCipherSuites(suites...))
	}
	if o.certs != "" {
		cert, err := loadCertificate(o.certs, o.key)
		if err != nil {
			return nil, err
		}
		opts = append(opts, dtls.WithCertificates(cert))
	}
	if o.mtu > 0 {
		opts = append(opts, dtls.WithMTU(o.mtu))
	}
	return opts, nil
}

func loadCertificate(certs, key string) (tls.Certificate, error) {
	var cert tls.Certificate
	for _, path := range strings.Split(certs, ",") {
		der, err := os.ReadFile(path)
		if err != nil {
			return cert, err
		}
		cert.Certificate = append(cert.Certificate, der)
	}
	der, err := os.ReadFile(key)
	if err != nil {
		return cert, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return cert, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return cert, errors.New("the key cannot sign")
	}
	cert.PrivateKey = signer
	return cert, nil
}

func pool(cas string) (*x509.CertPool, error) {
	p := x509.NewCertPool()
	for _, path := range strings.Split(cas, ",") {
		der, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		p.AddCert(c)
	}
	return p, nil
}

func report(conn *dtls.Conn) error {
	state, ok := conn.ConnectionState()
	if !ok {
		return errors.New("no connection state")
	}
	version := "?"
	switch state.NegotiatedVersion() {
	case protocol.Version1_3:
		version = "1.3"
	case protocol.Version1_2:
		version = "1.2"
	}
	fmt.Printf("handshake version=%s suite=%s peer_certificates=%d\n",
		version, state.CipherSuiteID, len(state.PeerCertificates))
	return nil
}

func keyUpdate(ctx context.Context, conn *dtls.Conn) error {
	if err := conn.UpdateKeys(ctx, dtls.KeyUpdateOptions{RequestPeerUpdate: true}); err != nil {
		return fmt.Errorf("key update: %w", err)
	}
	fmt.Println("key update done")
	return nil
}

func client(ctx context.Context, o options, addr *net.UDPAddr, opts []dtls.Option) error {
	copts := make([]dtls.ClientOption, 0, len(opts)+2)
	for _, op := range opts {
		copts = append(copts, op)
	}
	copts = append(copts, dtls.WithServerName(o.serverName))
	if o.cas != "" {
		p, err := pool(o.cas)
		if err != nil {
			return err
		}
		copts = append(copts, dtls.WithRootCAs(p))
	}
	conn, err := dtls.Dial("udp", addr, copts...)
	if err != nil {
		return err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	if err := report(conn); err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	for i := 1; i <= o.pings; i++ {
		if i == 2 && o.keyUpdate {
			if err := keyUpdate(ctx, conn); err != nil {
				return err
			}
		}
		ping := fmt.Sprintf("ping %d", i)
		if _, err := conn.Write([]byte(ping)); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return err
		}
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		fmt.Printf("echo %s\n", buf[:n])
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	fmt.Println("closed")
	return nil
}

func server(ctx context.Context, o options, addr *net.UDPAddr, opts []dtls.Option) error {
	sopts := make([]dtls.ServerOption, 0, len(opts)+2)
	for _, op := range opts {
		sopts = append(sopts, op)
	}
	switch o.clientAuth {
	case "none":
	case "optional":
		sopts = append(sopts, dtls.WithClientAuth(dtls.VerifyClientCertIfGiven))
	case "require":
		sopts = append(sopts, dtls.WithClientAuth(dtls.RequireAndVerifyClientCert))
	default:
		return fmt.Errorf("unknown client-auth %q", o.clientAuth)
	}
	if o.cas != "" {
		p, err := pool(o.cas)
		if err != nil {
			return err
		}
		sopts = append(sopts, dtls.WithClientCAs(p))
	}
	listener, err := dtls.ListenAddr("udp", addr, sopts...)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	fmt.Printf("listening %s\n", listener.Addr())
	c, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	conn, ok := c.(*dtls.Conn)
	if !ok {
		return errors.New("not a dtls.Conn")
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	if err := report(conn); err != nil {
		return err
	}
	// echo each record until the client closes; with -key-update, update
	// the keys (requesting the client's) after the first echo
	buf := make([]byte, 1<<16)
	for i := 1; ; i++ {
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return err
		}
		n, err := conn.Read(buf)
		if errors.Is(err, io.EOF) {
			fmt.Println("closed")
			return nil
		}
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		fmt.Printf("received %s\n", buf[:n])
		if _, err := conn.Write(buf[:n]); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		if i == 1 && o.keyUpdate {
			if err := keyUpdate(ctx, conn); err != nil {
				return err
			}
		}
	}
}
