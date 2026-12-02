package upstream

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"pgfirewall/internal/pgauth"
	"pgfirewall/internal/pgoutput"
	"pgfirewall/internal/relay"
)

const protocol30 = 196608

type Config struct {
	Addr         string
	User         string
	Password     string
	Database     string
	Slot         string
	Publication  string // legacy convenience used by tests when StartOptions is empty
	StartOptions string // validated/normalized pgoutput options including proto_version/publication_names

	// TLSMode: disable (default), prefer, require, or verify-full. verify-full
	// validates the server certificate and hostname. TLSCAFile optionally adds
	// a private CA; TLSClientCertFile/TLSClientKeyFile enable mTLS.
	TLSMode           string
	TLSCAFile         string
	TLSClientCertFile string
	TLSClientKeyFile  string
	ConnectTimeout    time.Duration
	ExpectedSystemID  string
	StartupParams     map[string]string
}

type SessionInfo struct {
	Parameters map[string]string
	BackendPID uint32
	BackendKey uint32
}

type Client struct {
	Config       Config
	Store        *relay.Store
	OnReady      func(bool)
	OnSystemInfo func(SystemInfo) error
}

// Run connects to an upstream PostgreSQL replication endpoint and copies
// XLogData into the durable relay. It sends StandbyStatusUpdate only after
// Store.Append has crossed its fsync durability boundary.
//
// Authentication supports PostgreSQL trust/AuthenticationOk plus configured mechanisms. The client must
// add TLS + SCRAM or use a mature PostgreSQL protocol library.
func (c *Client) Run(ctx context.Context) error {
	if c.Store == nil {
		return fmt.Errorf("nil relay store")
	}
	conn, br, err := connect(c.Config)
	if err != nil {
		return err
	}
	defer conn.Close()
	info, err := identifySystemOnConn(conn, br)
	if err != nil {
		return fmt.Errorf("identify upstream system: %w", err)
	}
	if c.Config.ExpectedSystemID != "" && info.SystemID != c.Config.ExpectedSystemID {
		return fmt.Errorf("source system identifier mismatch: got %s want %s", info.SystemID, c.Config.ExpectedSystemID)
	}
	if c.OnSystemInfo != nil {
		if err := c.OnSystemInfo(info); err != nil {
			return fmt.Errorf("persist source identity: %w", err)
		}
	}
	// Any bytes beyond SourceSafeLSN belong to an incomplete transaction from a
	// previous connection. PostgreSQL never received an ACK for them and will
	// replay them, so discard the unsafe tail before resuming.
	if err := c.Store.RollbackUnsafeTail(); err != nil {
		return fmt.Errorf("rollback unsafe tail: %w", err)
	}
	start := formatLSN(c.Store.SourceSafeLSN())
	opts := c.Config.StartOptions
	if opts == "" {
		opts = fmt.Sprintf("proto_version '1', publication_names '%s'", strings.ReplaceAll(c.Config.Publication, "'", "''"))
	}
	parsedOpts, err := pgoutput.ParseOptions(opts)
	if err != nil {
		return fmt.Errorf("invalid pgoutput options: %w", err)
	}
	decoder, err := pgoutput.NewDecoder(parsedOpts)
	if err != nil {
		return fmt.Errorf("initialize pgoutput decoder: %w", err)
	}
	q := fmt.Sprintf("START_REPLICATION SLOT %s LOGICAL %s (%s)", quoteIdent(c.Config.Slot), start, opts)
	if err := writeMessage(conn, 'Q', append([]byte(q), 0)); err != nil {
		return err
	}
	typ, _, err := readMessage(br)
	if err != nil {
		return err
	}
	if typ != 'W' {
		return fmt.Errorf("upstream expected CopyBothResponse, got %q", typ)
	}
	if c.OnReady != nil {
		c.OnReady(true)
		defer c.OnReady(false)
	}

	for {
		if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			return err
		}
		typ, p, err := readMessage(br)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			before := c.Store.SourceSafeLSN()
			if err := c.Store.FlushCommitMirror(); err != nil {
				return fmt.Errorf("required mirror time flush: %w", err)
			}
			after := c.Store.SourceSafeLSN()
			if after != before {
				if err := sendStatus(conn, after); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return err
		}
		if typ != 'd' || len(p) == 0 {
			continue
		}
		switch p[0] {
		case 'w': // XLogData
			if len(p) < 25 {
				return fmt.Errorf("short XLogData")
			}
			startLSN := binary.BigEndian.Uint64(p[1:9])
			endLSN := binary.BigEndian.Uint64(p[9:17])
			payload := append([]byte(nil), p[25:]...)
			msgs, err := decoder.Parse(payload)
			if err != nil {
				return fmt.Errorf("invalid pgoutput v%d payload: %w", parsedOpts.ProtocolVersion, err)
			}
			if err := appendPGOutputFrame(c.Store, startLSN, endLSN, payload, msgs); err != nil {
				// Critical invariant: on a durability failure we disconnect without
				// acknowledging unsafe bytes. PostgreSQL therefore retains/replays them.
				return fmt.Errorf("durability barrier at %s: %w", formatLSN(endLSN), err)
			}
			if err := sendStatus(conn, c.Store.SourceSafeLSN()); err != nil {
				return err
			}
		case 'k': // Primary keepalive
			if err := c.Store.FlushCommitMirror(); err != nil {
				return fmt.Errorf("required mirror keepalive flush: %w", err)
			}
			if len(p) >= 18 && p[17] != 0 {
				if err := sendStatus(conn, c.Store.SourceSafeLSN()); err != nil {
					return err
				}
			}
		}
	}
}

// appendPGOutputFrame splits an XLogData payload at transaction-safe logical
// message boundaries. PostgreSQL may place COMMIT and the beginning of a later
// transaction in the same transport frame; storing the whole frame as one
// source-safe record would expose/ACK bytes past the commit boundary.
func appendPGOutputFrame(store *relay.Store, startLSN, endLSN uint64, payload []byte, msgs []pgoutput.Message) error {
	chunkStart := 0
	for i, m := range msgs {
		if m.Boundary == pgoutput.BoundaryNone {
			continue
		}
		safe := m.SafeLSN
		if m.SafeUsesTransportEnd {
			// Protocol v2/v3 Stream Abort does not carry an explicit abort LSN.
			// The enclosing walEnd is safe only if Abort is the final logical
			// message in this XLogData frame; otherwise conservatively wait for a
			// later explicit boundary.
			if i != len(msgs)-1 {
				continue
			}
			safe = endLSN
		}
		if safe == 0 || m.EndOffset <= chunkStart || m.EndOffset > len(payload) {
			continue
		}
		chunk := append([]byte(nil), payload[chunkStart:m.EndOffset]...)
		if err := store.Append(relay.Record{LSN: startLSN, EndLSN: endLSN, Payload: chunk, SourceAckLSN: safe}); err != nil {
			return err
		}
		chunkStart = m.EndOffset
	}
	if chunkStart < len(payload) {
		chunk := append([]byte(nil), payload[chunkStart:]...)
		return store.Append(relay.Record{LSN: startLSN, EndLSN: endLSN, Payload: chunk, HoldSourceAck: true})
	}
	return nil
}

func connect(cfg Config) (net.Conn, *bufio.Reader, error) { return connectMode(cfg, true) }

// ConnectSQL opens an authenticated ordinary PostgreSQL session using the same TLS/SCRAM policy.
func ConnectSQL(cfg Config) (net.Conn, *bufio.Reader, error) { return connectMode(cfg, false) }

// ConnectSQLSession is ConnectSQL plus the upstream BackendKeyData and
// ParameterStatus values needed by a transparent proxy for cancellation and
// accurate session metadata.
func ConnectSQLSession(cfg Config) (net.Conn, *bufio.Reader, SessionInfo, error) {
	return connectModeSession(cfg, false)
}

// ConnectReplication opens a PostgreSQL replication-mode startup session. It is
// used by doctor to verify the separately configured replication endpoint and
// credentials without creating or mutating a slot.
func ConnectReplication(cfg Config) (net.Conn, *bufio.Reader, error) { return connectMode(cfg, true) }

// ConnectReplicationSession is the replication-mode variant that exposes the
// upstream BackendKeyData for SQL cancellation routing.
func ConnectReplicationSession(cfg Config) (net.Conn, *bufio.Reader, SessionInfo, error) {
	return connectModeSession(cfg, true)
}

func connectMode(cfg Config, replication bool) (net.Conn, *bufio.Reader, error) {
	c, br, _, err := connectModeSession(cfg, replication)
	return c, br, err
}

func connectModeSession(cfg Config, replication bool) (net.Conn, *bufio.Reader, SessionInfo, error) {
	var zero SessionInfo
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := net.DialTimeout("tcp", cfg.Addr, timeout)
	if err != nil {
		return nil, nil, zero, err
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if mode == "" {
		mode = "disable"
	}
	if mode != "disable" {
		packet := make([]byte, 8)
		binary.BigEndian.PutUint32(packet[:4], 8)
		binary.BigEndian.PutUint32(packet[4:], 80877103)
		if _, err := conn.Write(packet); err != nil {
			conn.Close()
			return nil, nil, zero, err
		}
		var resp [1]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			conn.Close()
			return nil, nil, zero, err
		}
		if resp[0] == 'S' {
			host, _, _ := net.SplitHostPort(cfg.Addr)
			tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
			if mode != "verify-full" {
				tc.InsecureSkipVerify = true
			} // encryption-only modes match libpq semantics.
			if cfg.TLSCAFile != "" {
				pem, err := os.ReadFile(cfg.TLSCAFile)
				if err != nil {
					conn.Close()
					return nil, nil, zero, err
				}
				pool, err := x509.SystemCertPool()
				if err != nil || pool == nil {
					pool = x509.NewCertPool()
				}
				if !pool.AppendCertsFromPEM(pem) {
					conn.Close()
					return nil, nil, zero, fmt.Errorf("no certificates in CA file")
				}
				tc.RootCAs = pool
			}
			if cfg.TLSClientCertFile != "" || cfg.TLSClientKeyFile != "" {
				cert, err := tls.LoadX509KeyPair(cfg.TLSClientCertFile, cfg.TLSClientKeyFile)
				if err != nil {
					conn.Close()
					return nil, nil, zero, err
				}
				tc.Certificates = []tls.Certificate{cert}
			}
			tlsConn := tls.Client(conn, tc)
			if err := tlsConn.Handshake(); err != nil {
				conn.Close()
				return nil, nil, zero, err
			}
			conn = tlsConn
		} else if resp[0] == 'N' {
			if mode == "require" || mode == "verify-full" {
				conn.Close()
				return nil, nil, zero, fmt.Errorf("upstream refused TLS")
			}
		} else {
			conn.Close()
			return nil, nil, zero, fmt.Errorf("invalid SSL negotiation response %q", resp[0])
		}
	}
	br := bufio.NewReader(conn)
	info, err := startupSession(conn, br, cfg, replication)
	if err != nil {
		conn.Close()
		return nil, nil, zero, err
	}
	return conn, br, info, nil
}

func startup(conn net.Conn, br *bufio.Reader, cfg Config, replication bool) error {
	_, err := startupSession(conn, br, cfg, replication)
	return err
}

func startupSession(conn net.Conn, br *bufio.Reader, cfg Config, replication bool) (SessionInfo, error) {
	info := SessionInfo{Parameters: map[string]string{}}
	user := cfg.User
	if user == "" {
		user = "postgres"
	}
	db := cfg.Database
	if db == "" {
		db = "postgres"
	}
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, protocol30)
	kvs := [][2]string{{"user", user}, {"database", db}}
	if replication {
		kvs = append(kvs, [2]string{"replication", "database"})
	}
	seenApp := false
	keys := make([]string, 0, len(cfg.StartupParams))
	for k := range cfg.StartupParams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == "user" || lk == "database" || lk == "replication" || lk == "password" {
			continue
		}
		v := cfg.StartupParams[k]
		if strings.IndexByte(k, 0) >= 0 || strings.IndexByte(v, 0) >= 0 {
			return SessionInfo{}, fmt.Errorf("invalid NUL in startup parameter")
		}
		if lk == "application_name" {
			seenApp = true
		}
		kvs = append(kvs, [2]string{k, v})
	}
	if !seenApp {
		kvs = append(kvs, [2]string{"application_name", "pgfirewall-upstream"})
	}
	for _, kv := range kvs {
		body = append(body, []byte(kv[0])...)
		body = append(body, 0)
		body = append(body, []byte(kv[1])...)
		body = append(body, 0)
	}
	body = append(body, 0)
	packet := make([]byte, 4)
	binary.BigEndian.PutUint32(packet, uint32(len(body)+4))
	packet = append(packet, body...)
	if _, err := conn.Write(packet); err != nil {
		return SessionInfo{}, err
	}
	var scram *pgauth.Client
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			return SessionInfo{}, err
		}
		switch typ {
		case 'R':
			if len(p) < 4 {
				return SessionInfo{}, fmt.Errorf("short authentication response")
			}
			code := binary.BigEndian.Uint32(p[:4])
			switch code {
			case 0:
				// AuthenticationOk.
			case 3: // cleartext password (still protected when TLS is enabled)
				if err := writeMessage(conn, 'p', append([]byte(cfg.Password), 0)); err != nil {
					return SessionInfo{}, err
				}
			case 5: // MD5 password
				if len(p) != 8 {
					return SessionInfo{}, fmt.Errorf("invalid MD5 auth challenge")
				}
				inner := md5.Sum([]byte(cfg.Password + user))
				outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), p[4:8]...))
				resp := "md5" + hex.EncodeToString(outer[:])
				if err := writeMessage(conn, 'p', append([]byte(resp), 0)); err != nil {
					return SessionInfo{}, err
				}
			case 10: // SASL mechanisms
				if !bytesContainsCString(p[4:], pgauth.Mechanism) {
					return SessionInfo{}, fmt.Errorf("upstream does not offer %s", pgauth.Mechanism)
				}
				scram = &pgauth.Client{User: user, Password: cfg.Password}
				initial, err := scram.Initial()
				if err != nil {
					return SessionInfo{}, err
				}
				payload := append([]byte(pgauth.Mechanism), 0)
				lb := make([]byte, 4)
				binary.BigEndian.PutUint32(lb, uint32(len(initial)))
				payload = append(payload, lb...)
				payload = append(payload, initial...)
				if err := writeMessage(conn, 'p', payload); err != nil {
					return SessionInfo{}, err
				}
			case 11: // SASLContinue
				if scram == nil {
					return SessionInfo{}, fmt.Errorf("unexpected SASLContinue")
				}
				final, err := scram.Continue(string(p[4:]))
				if err != nil {
					return SessionInfo{}, err
				}
				if err := writeMessage(conn, 'p', []byte(final)); err != nil {
					return SessionInfo{}, err
				}
			case 12: // SASLFinal
				if scram == nil {
					return SessionInfo{}, fmt.Errorf("unexpected SASLFinal")
				}
				if err := scram.Final(string(p[4:])); err != nil {
					return SessionInfo{}, err
				}
			default:
				return SessionInfo{}, fmt.Errorf("unsupported upstream auth method %d", code)
			}
		case 'S':
			parts := bytes.SplitN(p, []byte{0}, 2)
			if len(parts) == 2 {
				info.Parameters[string(parts[0])] = strings.TrimSuffix(string(parts[1]), "\x00")
			}
		case 'K':
			if len(p) != 8 {
				return SessionInfo{}, fmt.Errorf("invalid BackendKeyData length %d", len(p))
			}
			info.BackendPID = binary.BigEndian.Uint32(p[:4])
			info.BackendKey = binary.BigEndian.Uint32(p[4:])
		case 'E':
			return SessionInfo{}, fmt.Errorf("upstream startup error: %s", pgErrorMessage(p))
		case 'Z':
			return info, nil
		}
	}
}

// SendCancel forwards PostgreSQL's out-of-band CancelRequest to the exact
// upstream backend that owns a proxied SQL session.
func SendCancel(cfg Config, pid, key uint32) error {
	if pid == 0 || key == 0 {
		return fmt.Errorf("upstream backend cancellation key unavailable")
	}
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	c, err := net.DialTimeout("tcp", cfg.Addr, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	p := make([]byte, 16)
	binary.BigEndian.PutUint32(p[:4], 16)
	binary.BigEndian.PutUint32(p[4:8], 80877102)
	binary.BigEndian.PutUint32(p[8:12], pid)
	binary.BigEndian.PutUint32(p[12:16], key)
	_, err = c.Write(p)
	return err
}

func bytesContainsCString(p []byte, want string) bool {
	for len(p) > 0 {
		i := strings.IndexByte(string(p), 0)
		if i < 0 {
			return false
		}
		if string(p[:i]) == want {
			return true
		}
		p = p[i+1:]
	}
	return false
}

func pgErrorMessage(p []byte) string {
	for len(p) > 1 {
		code := p[0]
		p = p[1:]
		i := strings.IndexByte(string(p), 0)
		if i < 0 {
			break
		}
		v := string(p[:i])
		p = p[i+1:]
		if code == 'M' {
			return v
		}
	}
	return "PostgreSQL error"
}

func sendStatus(w io.Writer, flush uint64) error {
	p := make([]byte, 1+8*4+1)
	p[0] = 'r'
	binary.BigEndian.PutUint64(p[1:9], flush)   // write
	binary.BigEndian.PutUint64(p[9:17], flush)  // flush
	binary.BigEndian.PutUint64(p[17:25], flush) // apply
	binary.BigEndian.PutUint64(p[25:33], uint64(pgMicros(time.Now())))
	p[33] = 0
	return writeMessage(w, 'd', p)
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
func formatLSN(v uint64) string  { return fmt.Sprintf("%X/%08X", v>>32, uint32(v)) }

func pgMicros(t time.Time) int64 {
	return t.UTC().Sub(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)).Microseconds()
}

func readMessage(br *bufio.Reader) (byte, []byte, error) {
	typ, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var l uint32
	if err := binary.Read(br, binary.BigEndian, &l); err != nil {
		return 0, nil, err
	}
	if l < 4 || l > 64<<20 {
		return 0, nil, fmt.Errorf("bad message length %d", l)
	}
	p := make([]byte, l-4)
	_, err = io.ReadFull(br, p)
	return typ, p, err
}

func writeMessage(w io.Writer, typ byte, payload []byte) error {
	h := make([]byte, 5)
	h[0] = typ
	binary.BigEndian.PutUint32(h[1:], uint32(len(payload)+4))
	if _, err := w.Write(h); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// QueryScalar executes a simple-query-protocol statement and returns the first
// column of the first DataRow. It is intentionally tiny and used by `doctor`
// for source preflight checks without adding a PostgreSQL driver dependency.
func QueryScalar(cfg Config, query string) (string, error) {
	conn, br, err := ConnectSQL(cfg)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := writeMessage(conn, 'Q', append([]byte(query), 0)); err != nil {
		return "", err
	}
	var first *string
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			return "", err
		}
		switch typ {
		case 'D':
			if first != nil {
				continue
			}
			if len(p) < 6 {
				return "", fmt.Errorf("short DataRow")
			}
			n := binary.BigEndian.Uint16(p[:2])
			if n == 0 {
				continue
			}
			ln := int32(binary.BigEndian.Uint32(p[2:6]))
			if ln < 0 {
				v := ""
				first = &v
				continue
			}
			if int(ln)+6 > len(p) {
				return "", fmt.Errorf("short DataRow value")
			}
			v := string(p[6 : 6+int(ln)])
			first = &v
		case 'E':
			return "", fmt.Errorf("upstream query failed: %s", errorMessage(p))
		case 'Z':
			if first == nil {
				return "", fmt.Errorf("query returned no rows")
			}
			return *first, nil
		}
	}
}

func errorMessage(p []byte) string {
	var msg string
	for len(p) > 1 && p[0] != 0 {
		kind := p[0]
		p = p[1:]
		i := bytes.IndexByte(p, 0)
		if i < 0 {
			break
		}
		if kind == 'M' {
			msg = string(p[:i])
		}
		p = p[i+1:]
	}
	if msg == "" {
		return "PostgreSQL error"
	}
	return msg
}

// SQLSession is a dependency-free PostgreSQL simple-query session used by the
// active-active applier and certification tooling. It intentionally exposes
// only complete statement/result boundaries; callers retain transaction control
// with BEGIN/COMMIT/ROLLBACK on the same connection.
type SQLSession struct {
	conn net.Conn
	br   *bufio.Reader
}

func OpenSQLSession(cfg Config) (*SQLSession, error) {
	c, br, err := ConnectSQL(cfg)
	if err != nil {
		return nil, err
	}
	return &SQLSession{conn: c, br: br}, nil
}
func (s *SQLSession) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	e := s.conn.Close()
	s.conn = nil
	return e
}
func (s *SQLSession) Query(query string) ([][]*string, error) {
	if s == nil || s.conn == nil {
		return nil, fmt.Errorf("SQL session closed")
	}
	if err := writeMessage(s.conn, 'Q', append([]byte(query), 0)); err != nil {
		return nil, err
	}
	var rows [][]*string
	for {
		typ, p, err := readMessage(s.br)
		if err != nil {
			return nil, err
		}
		switch typ {
		case 'D':
			vals, err := parseTextDataRow(p)
			if err != nil {
				return nil, err
			}
			rows = append(rows, vals)
		case 'E':
			return nil, fmt.Errorf("upstream query failed: %s", errorMessage(p))
		case 'Z':
			return rows, nil
		}
	}
}
func (s *SQLSession) Exec(query string) error { _, err := s.Query(query); return err }

// ExecSQL executes one simple-query statement in a fresh authenticated session.
func ExecSQL(cfg Config, query string) error {
	s, err := OpenSQLSession(cfg)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Exec(query)
}
