package pgproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pgfirewall/internal/pgauth"
	"pgfirewall/internal/relay"
	"pgfirewall/internal/upstream"
)

const (
	protocol30    = 196608
	sslRequest    = 80877103
	cancelRequest = 80877102
)

var (
	createSlotRE = regexp.MustCompile(`(?i)^\s*CREATE_REPLICATION_SLOT\s+"?([a-zA-Z0-9_]+)"?\s+(?:TEMPORARY\s+)?LOGICAL\s+([a-zA-Z0-9_]+)(.*)$`)
	dropSlotRE   = regexp.MustCompile(`(?i)^\s*DROP_REPLICATION_SLOT\s+"?([a-zA-Z0-9_]+)"?`)
	startReplRE  = regexp.MustCompile(`(?i)^\s*START_REPLICATION\s+SLOT\s+"?([a-zA-Z0-9_]+)"?\s+LOGICAL\s+([0-9A-Fa-f]+/[0-9A-Fa-f]+)`)
	literalRE    = regexp.MustCompile(`'([^']*)'`)
)

type Server struct {
	Store              *relay.Store
	DBName             string
	SystemID           string
	ServerVersion      string
	ServerVersionNum   string
	SharedUpstreamSlot string
	SharedStartOptions string

	// UpstreamSQLAddr enables transparent passthrough for ordinary JDBC/SQL
	// traffic. Only the tiny replication-slot control-plane subset is
	// virtualized locally. The upstream SQL connection expects
	// trust/AuthenticationOk; production requires TLS/SCRAM.
	UpstreamSQLAddr           string
	UpstreamReplicationAddr   string
	UpstreamUser              string
	UpstreamPassword          string
	UpstreamDatabase          string
	UpstreamTLSMode           string
	UpstreamTLSCAFile         string
	UpstreamTLSClientCertFile string
	UpstreamTLSClientKeyFile  string

	// TLSConfig enables PostgreSQL SSLRequest negotiation for downstream clients.
	// Users maps PostgreSQL startup usernames to passwords and enables
	// SCRAM-SHA-256 authentication. Empty Users preserves trust mode for local
	// development only.
	TLSConfig *tls.Config
	// RequireClientTLS rejects downstream connections that did not negotiate TLS.
	RequireClientTLS bool
	Users            map[string]string

	snapshotSeq atomic.Uint64
	snapshotMu  sync.RWMutex
	snapshots   map[string]uint64

	leaseMu sync.Mutex
	leases  map[string]*upstream.SlotLease

	upstreamMu        sync.Mutex
	upstreams         map[string]runningUpstream
	upstreamReady     atomic.Bool
	upstreamStatusMu  sync.RWMutex
	lastUpstreamError string

	cancelSeq atomic.Uint32
	cancelMu  sync.Mutex
	cancels   map[uint32]*cancelSession
}

type cancelSession struct {
	key   uint32
	mu    sync.RWMutex
	proxy *sqlProxy
}

func (c *cancelSession) setProxy(p *sqlProxy) {
	c.mu.Lock()
	c.proxy = p
	c.mu.Unlock()
}

func (c *cancelSession) cancel() error {
	c.mu.RLock()
	p := c.proxy
	c.mu.RUnlock()
	if p == nil {
		return nil
	}
	return p.cancel()
}

type runningUpstream struct {
	cancel       context.CancelFunc
	done         chan struct{}
	startOptions string
}

func (s *Server) dbName() string {
	if s.DBName == "" {
		return "postgres"
	}
	return s.DBName
}

func (s *Server) serverVersion() string {
	if s.ServerVersion != "" {
		return s.ServerVersion
	}
	return "18.6"
}

func (s *Server) serverVersionNum() string {
	if s.ServerVersionNum != "" {
		return s.ServerVersionNum
	}
	return "180006"
}

func (s *Server) systemID() string {
	if s.SystemID == "" {
		return "7350000000000000001"
	}
	return s.SystemID
}

func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() { _ = s.handle(c) }()
	}
}

func (s *Server) handle(raw net.Conn) error {
	c, br, req, err := readStartup(raw, s.TLSConfig)
	if err != nil {
		_ = raw.Close()
		return err
	}
	defer c.Close()
	if req.cancel {
		s.cancelMu.Lock()
		cs := s.cancels[req.cancelPID]
		s.cancelMu.Unlock()
		if cs != nil && cs.key == req.cancelKey {
			_ = cs.cancel() // CancelRequest intentionally receives no response.
		}
		return nil
	}
	// Offering TLS is not the same as requiring it: a client can simply skip
	// SSLRequest and send credentials and CDC row data in cleartext. Reject that
	// before authentication so no secret is read off an unencrypted socket.
	if s.RequireClientTLS {
		if _, ok := c.(*tls.Conn); !ok {
			_ = errorResponse(c, "28000", "TLS is required for client connections")
			return fmt.Errorf("plaintext client connection rejected: TLS required")
		}
	}
	params := req.params
	if err := s.authenticate(c, br, params["user"]); err != nil {
		_ = errorResponse(c, "28P01", "authentication failed")
		return err
	}

	pid := s.cancelSeq.Add(1) + 10000
	var kb [4]byte
	if _, err := rand.Read(kb[:]); err != nil {
		return err
	}
	key := binary.BigEndian.Uint32(kb[:])
	if key == 0 {
		key = 1
	}
	cs := &cancelSession{key: key}
	s.cancelMu.Lock()
	if s.cancels == nil {
		s.cancels = map[uint32]*cancelSession{}
	}
	s.cancels[pid] = cs
	s.cancelMu.Unlock()
	defer func() {
		s.cancelMu.Lock()
		delete(s.cancels, pid)
		s.cancelMu.Unlock()
	}()

	_ = parameterStatus(c, "server_version", s.serverVersion())
	_ = parameterStatus(c, "server_version_num", s.serverVersionNum())
	_ = parameterStatus(c, "client_encoding", "UTF8")
	_ = parameterStatus(c, "DateStyle", "ISO, MDY")
	_ = parameterStatus(c, "integer_datetimes", "on")
	_ = parameterStatus(c, "standard_conforming_strings", "on")
	_ = backendKeyData(c, pid, key)
	if err := ready(c); err != nil {
		return err
	}

	v := params["replication"]
	isReplication := strings.EqualFold(v, "database") || v == "1" || strings.EqualFold(v, "true")
	if isReplication {
		return s.handleReplication(c, br, params, cs)
	}
	return s.handleSQL(c, br, params, cs)
}

func (s *Server) handleReplication(c net.Conn, br *bufio.Reader, startupParams map[string]string, cs *cancelSession) error {
	var proxy *sqlProxy
	defer func() {
		if proxy != nil {
			proxy.close()
		}
	}()
	getProxy := func() (*sqlProxy, error) {
		if proxy != nil {
			return proxy, nil
		}
		p, err := openReplicationSQLProxy(s.upstreamConfig(""), startupParams)
		if err != nil {
			return nil, err
		}
		proxy = p
		if cs != nil {
			cs.setProxy(proxy)
		}
		return proxy, nil
	}
	for {
		typ, payload, err := readMessage(br)
		if err != nil {
			return err
		}
		switch typ {
		case 'Q':
			q := strings.TrimSpace(strings.TrimSuffix(string(payload), "\x00"))
			uq := strings.ToUpper(q)
			switch {
			case strings.HasPrefix(uq, "IDENTIFY_SYSTEM"):
				if err := s.identify(c); err != nil {
					return err
				}
			case createSlotRE.MatchString(q):
				m := createSlotRE.FindStringSubmatch(q)
				if snapshotUseRequested(q) {
					_ = errorResponse(c, "0A000", "firewall v1 does not support CREATE_REPLICATION_SLOT SNAPSHOT 'use'")
					_ = ready(c)
					continue
				}
				exportSnapshot := wantsExportSnapshot(q)
				failover := failoverRequested(q)
				twoPhase := twoPhaseRequested(q)
				if err := s.createSlot(c, m[1], m[2], exportSnapshot, failover, twoPhase); err != nil {
					return err
				}
			case dropSlotRE.MatchString(q):
				name := dropSlotRE.FindStringSubmatch(q)[1]
				if err := s.dropProtectedSlot(name); err != nil {
					_ = errorResponse(c, "55006", err.Error())
					_ = ready(c)
					continue
				}
				if err := commandComplete(c, "DROP_REPLICATION_SLOT"); err != nil {
					return err
				}
				if err := ready(c); err != nil {
					return err
				}
			case startReplRE.MatchString(q):
				m := startReplRE.FindStringSubmatch(q)
				start, err := parseLSN(m[2])
				if err != nil {
					_ = errorResponse(c, "22023", err.Error())
					_ = ready(c)
					continue
				}
				opts, err := parsePGOutputOptions(q)
				if err != nil {
					_ = errorResponse(c, "0A000", err.Error())
					_ = ready(c)
					continue
				}
				if err := s.Store.EnsureSlot(m[1], start); err != nil {
					return err
				}
				if s.UpstreamReplicationAddr != "" {
					if err := s.ensureUpstream(m[1], opts.normalized()); err != nil {
						_ = errorResponse(c, "08006", err.Error())
						_ = ready(c)
						continue
					}
				}
				return s.stream(c, br, m[1], start)
			default:
				// Logical replication connections are also allowed to issue normal
				// SQL via the simple-query protocol. Debezium uses this capability
				// for server checks/publication management. Do not accidentally pass
				// unsupported replication-control commands through to the real source,
				// because that would bypass virtual slot state.
				if isReplicationControlQuery(uq) {
					_ = errorResponse(c, "0A000", "unsupported replication control command")
					_ = ready(c)
					continue
				}
				p, err := getProxy()
				if err != nil {
					_ = errorResponse(c, "08001", "upstream replication SQL passthrough unavailable: "+err.Error())
					_ = ready(c)
					continue
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
			}
		case 'X':
			return nil
		default:
			return fmt.Errorf("unexpected replication frontend message %q", typ)
		}
	}
}

func isReplicationControlQuery(upper string) bool {
	u := strings.TrimSpace(upper)
	return strings.HasPrefix(u, "CREATE_REPLICATION_SLOT") ||
		strings.HasPrefix(u, "DROP_REPLICATION_SLOT") ||
		strings.HasPrefix(u, "START_REPLICATION") ||
		strings.HasPrefix(u, "ALTER_REPLICATION_SLOT") ||
		strings.HasPrefix(u, "READ_REPLICATION_SLOT") ||
		strings.HasPrefix(u, "TIMELINE_HISTORY") ||
		strings.HasPrefix(u, "BASE_BACKUP")
}

// Extended-query protocol state. PgJDBC uses this path for PreparedStatement,
// including Debezium's pg_replication_slots lookup.
type preparedStatement struct {
	query     string
	paramOIDs []uint32
	virtual   bool
}

type boundPortal struct {
	statement     string
	params        []*string
	resultFormats []int16
	virtual       bool
}

func (s *Server) handleSQL(c net.Conn, br *bufio.Reader, startupParams map[string]string, cs *cancelSession) error {
	statements := map[string]preparedStatement{}
	portals := map[string]boundPortal{}
	var proxy *sqlProxy
	proxyUsedInCycle := false
	defer func() {
		if proxy != nil {
			proxy.close()
		}
	}()
	getProxy := func() (*sqlProxy, error) {
		if proxy != nil {
			return proxy, nil
		}
		p, err := openSQLProxy(s.upstreamSQLConfig(startupParams), startupParams)
		if err != nil {
			return nil, err
		}
		proxy = p
		if cs != nil {
			cs.setProxy(proxy)
		}
		return proxy, nil
	}

	for {
		typ, payload, err := readMessage(br)
		if err != nil {
			return err
		}
		switch typ {
		case 'Q':
			q := strings.TrimSpace(strings.TrimSuffix(string(payload), "\x00"))
			res, handled, err := s.virtualSQL(q, nil)
			if err != nil {
				_ = errorResponse(c, sqlState(err), err.Error())
				_ = ready(c)
				continue
			}
			if !handled {
				p, err := getProxy()
				if err != nil {
					_ = errorResponse(c, "08001", "upstream SQL passthrough unavailable: "+err.Error())
					_ = ready(c)
					continue
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				continue
			}
			if err := writeSQLResult(c, res, nil); err != nil {
				return err
			}
			if err := readyWithStatus(c, proxy.lastReadyStatus()); err != nil {
				return err
			}

		case 'P': // Parse
			name, query, oids, err := parseParse(payload)
			if err != nil {
				return err
			}
			virtual := s.isVirtualSQLQuery(query)
			statements[name] = preparedStatement{query: query, paramOIDs: oids, virtual: virtual}
			if virtual {
				if err := writeMessage(c, '1', nil); err != nil { // ParseComplete
					return err
				}
			} else {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				proxyUsedInCycle = true
			}

		case 'B': // Bind
			portalName, stmtName, params, resultFormats, err := parseBind(payload)
			if err != nil {
				return err
			}
			st, ok := statements[stmtName]
			if !ok {
				_ = errorResponse(c, "26000", "unknown prepared statement")
				continue
			}
			portals[portalName] = boundPortal{statement: stmtName, params: params, resultFormats: resultFormats, virtual: st.virtual}
			if st.virtual {
				if err := writeMessage(c, '2', nil); err != nil { // BindComplete
					return err
				}
			} else {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				proxyUsedInCycle = true
			}

		case 'D': // Describe statement or portal
			kind, name, err := parseDescribe(payload)
			if err != nil {
				return err
			}
			var virtual bool
			if kind == 'S' {
				st, ok := statements[name]
				if !ok {
					_ = errorResponse(c, "26000", "unknown prepared statement")
					continue
				}
				virtual = st.virtual
				if virtual {
					if err := parameterDescription(c, st.paramOIDs); err != nil {
						return err
					}
					res, handled, _ := s.virtualSQL(st.query, nil)
					if handled && len(res.cols) > 0 {
						if err := rowDescriptionWithFormats(c, res.cols, nil); err != nil {
							return err
						}
					} else if err := writeMessage(c, 'n', nil); err != nil {
						return err
					}
				}
			} else {
				portal, ok := portals[name]
				if !ok {
					_ = errorResponse(c, "34000", "unknown portal")
					continue
				}
				virtual = portal.virtual
				if virtual {
					st := statements[portal.statement]
					res, handled, _ := s.virtualSQL(st.query, portal.params)
					if handled && len(res.cols) > 0 {
						if err := rowDescriptionWithFormats(c, res.cols, portal.resultFormats); err != nil {
							return err
						}
					} else if err := writeMessage(c, 'n', nil); err != nil {
						return err
					}
				}
			}
			if !virtual {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				proxyUsedInCycle = true
			}

		case 'E': // Execute
			portalName, _, err := parseExecute(payload)
			if err != nil {
				return err
			}
			portal, ok := portals[portalName]
			if !ok {
				_ = errorResponse(c, "34000", "unknown portal")
				continue
			}
			if !portal.virtual {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				proxyUsedInCycle = true
				continue
			}
			st := statements[portal.statement]
			res, handled, err := s.virtualSQL(st.query, portal.params)
			if err != nil {
				_ = errorResponse(c, sqlState(err), err.Error())
				continue
			}
			if !handled {
				return fmt.Errorf("internal routing error: virtual prepared query became non-virtual")
			}
			if err := writeRowsAndComplete(c, res, portal.resultFormats); err != nil {
				return err
			}

		case 'S': // Sync
			if proxyUsedInCycle {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				proxyUsedInCycle = false
			} else if err := readyWithStatus(c, proxy.lastReadyStatus()); err != nil {
				return err
			}
		case 'H': // Flush
			if proxyUsedInCycle {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
			}
		case 'C': // Close statement or portal
			kind, name, err := parseDescribe(payload)
			if err != nil {
				return err
			}
			virtual := true
			if kind == 'S' {
				if st, ok := statements[name]; ok {
					virtual = st.virtual
				}
				delete(statements, name)
			} else {
				if ptl, ok := portals[name]; ok {
					virtual = ptl.virtual
				}
				delete(portals, name)
			}
			if virtual {
				if err := writeMessage(c, '3', nil); err != nil {
					return err
				}
			} else {
				p, err := getProxy()
				if err != nil {
					return err
				}
				if err := p.forward(c, typ, payload); err != nil {
					return err
				}
				proxyUsedInCycle = true
			}
		case 'X':
			if proxy != nil {
				_ = proxy.forward(io.Discard, 'X', payload)
			}
			return nil
		default:
			return fmt.Errorf("unexpected SQL frontend message %q", typ)
		}
	}
}

func (s *Server) isVirtualSQLQuery(q string) bool {
	lower := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(q, ";")))
	return strings.Contains(lower, "from pg_replication_slots") ||
		strings.Contains(lower, "pg_logical_slot_peek_binary_changes") ||
		strings.Contains(lower, "pg_replication_slot_advance") ||
		strings.Contains(lower, "pg_drop_replication_slot") ||
		(s.UpstreamReplicationAddr == "" && strings.HasPrefix(lower, "set transaction snapshot")) ||
		lower == "show server_version_num" ||
		isSingleExpressionSelect(lower, "current_database()") ||
		(s.UpstreamSQLAddr == "" && (strings.Contains(lower, "pg_is_in_recovery()") ||
			strings.Contains(lower, "pg_current_wal_lsn()") ||
			strings.Contains(lower, "pg_current_xlog_location()")))
}

// isSingleExpressionSelect reports whether q's projection is exactly expr and
// nothing else, as in "SELECT current_database()". Queries that merely mention a
// virtual function while projecting other columns must reach the real server:
// Debezium's connection validation runs
// "SELECT version(), current_user, current_database()" and its JDBC metadata
// lookup runs 'SELECT current_database() AS "TABLE_CAT", n.nspname AS ...', and
// both read back every column. Answering either from a single-column virtual
// result fails the connector with "The column index is out of range: 2, number
// of columns: 1".
func isSingleExpressionSelect(q, expr string) bool {
	rest := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(q), ";"))
	if !strings.HasPrefix(rest, "select") {
		return false
	}
	rest = strings.TrimSpace(rest[len("select"):])
	if strings.Contains(rest, ",") {
		return false // more than one projected column
	}
	if i := strings.Index(rest, " as "); i >= 0 {
		rest = strings.TrimSpace(rest[:i])
	}
	return rest == expr
}

type startupRequestInfo struct {
	params    map[string]string
	cancel    bool
	cancelPID uint32
	cancelKey uint32
}

func readStartup(raw net.Conn, tlsConfig *tls.Config) (net.Conn, *bufio.Reader, startupRequestInfo, error) {
	c := raw
	br := bufio.NewReader(c)
	for {
		var l uint32
		if err := binary.Read(br, binary.BigEndian, &l); err != nil {
			return c, br, startupRequestInfo{}, err
		}
		if l < 8 || l > 1<<20 {
			return c, br, startupRequestInfo{}, fmt.Errorf("bad startup length %d", l)
		}
		body := make([]byte, l-4)
		if _, err := io.ReadFull(br, body); err != nil {
			return c, br, startupRequestInfo{}, err
		}
		code := binary.BigEndian.Uint32(body[:4])
		if code == sslRequest {
			if tlsConfig == nil {
				if _, err := c.Write([]byte{'N'}); err != nil {
					return c, br, startupRequestInfo{}, err
				}
				continue
			}
			if _, err := c.Write([]byte{'S'}); err != nil {
				return c, br, startupRequestInfo{}, err
			}
			tc := tls.Server(c, tlsConfig.Clone())
			if err := tc.Handshake(); err != nil {
				return c, br, startupRequestInfo{}, err
			}
			c = tc
			br = bufio.NewReader(c)
			continue
		}
		if code == cancelRequest {
			if len(body) != 12 {
				return c, br, startupRequestInfo{}, fmt.Errorf("invalid CancelRequest length")
			}
			return c, br, startupRequestInfo{cancel: true, cancelPID: binary.BigEndian.Uint32(body[4:8]), cancelKey: binary.BigEndian.Uint32(body[8:12])}, nil
		}
		if code != protocol30 {
			return c, br, startupRequestInfo{}, fmt.Errorf("unsupported protocol %d", code)
		}
		p := map[string]string{}
		parts := strings.Split(string(body[4:]), "\x00")
		for i := 0; i+1 < len(parts); i += 2 {
			if parts[i] == "" {
				break
			}
			p[parts[i]] = parts[i+1]
		}
		return c, br, startupRequestInfo{params: p}, nil
	}
}

func (s *Server) authenticate(c net.Conn, br *bufio.Reader, user string) error {
	if len(s.Users) == 0 {
		return authOK(c)
	}
	password, ok := s.Users[user]
	if !ok {
		password = "__pgfirewall_invalid_user__"
	}
	// AuthenticationSASL: int32(10), mechanism C-string list, empty terminator.
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, 10)
	p = append(p, []byte(pgauth.Mechanism)...)
	p = append(p, 0, 0)
	if err := writeMessage(c, 'R', p); err != nil {
		return err
	}
	typ, initial, err := readMessage(br)
	if err != nil {
		return err
	}
	if typ != 'p' {
		return fmt.Errorf("expected SASLInitialResponse")
	}
	pos := bytes.IndexByte(initial, 0)
	if pos < 0 || string(initial[:pos]) != pgauth.Mechanism || pos+5 > len(initial) {
		return fmt.Errorf("invalid SASL initial response")
	}
	n := int(int32(binary.BigEndian.Uint32(initial[pos+1 : pos+5])))
	if n < 0 || pos+5+n != len(initial) {
		return fmt.Errorf("invalid SASL initial response length")
	}
	ss := &pgauth.Server{User: user, Password: password}
	first, err := ss.Begin(string(initial[pos+5:]))
	if err != nil {
		return err
	}
	cont := make([]byte, 4)
	binary.BigEndian.PutUint32(cont, 11)
	cont = append(cont, []byte(first)...)
	if err := writeMessage(c, 'R', cont); err != nil {
		return err
	}
	typ, final, err := readMessage(br)
	if err != nil {
		return err
	}
	if typ != 'p' {
		return fmt.Errorf("expected SASLResponse")
	}
	serverFinal, err := ss.Finish(string(final))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("unknown user")
	}
	fin := make([]byte, 4)
	binary.BigEndian.PutUint32(fin, 12)
	fin = append(fin, []byte(serverFinal)...)
	if err := writeMessage(c, 'R', fin); err != nil {
		return err
	}
	return authOK(c)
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
		return 0, nil, fmt.Errorf("bad msg len %d", l)
	}
	p := make([]byte, l-4)
	_, err = io.ReadFull(br, p)
	return typ, p, err
}

func writeMessage(w io.Writer, typ byte, payload []byte) error {
	hdr := make([]byte, 5)
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)+4))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func authOK(w io.Writer) error { b := make([]byte, 4); return writeMessage(w, 'R', b) }
func parameterStatus(w io.Writer, k, v string) error {
	return writeMessage(w, 'S', append(append([]byte(k), 0), append([]byte(v), 0)...))
}
func backendKeyData(w io.Writer, pid, key uint32) error {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b, pid)
	binary.BigEndian.PutUint32(b[4:], key)
	return writeMessage(w, 'K', b)
}
func ready(w io.Writer) error                     { return writeMessage(w, 'Z', []byte{'I'}) }
func commandComplete(w io.Writer, s string) error { return writeMessage(w, 'C', append([]byte(s), 0)) }

// readyWithStatus emits a ReadyForQuery message whose transaction-status byte
// mirrors the real upstream's last reported state. It is used only for
// virtualized answers inside handleSQL, where the client's connection is
// genuinely still inside a transaction on the upstream but pgfirewall has
// answered a query without forwarding it. Sending 'I' there would lie to the
// client and desynchronize its transaction-state tracking.
func readyWithStatus(w io.Writer, status byte) error {
	if status == 0 {
		status = 'I'
	}
	return writeMessage(w, 'Z', []byte{status})
}

func errorResponse(w io.Writer, code, msg string) error {
	p := []byte{'S'}
	p = append(p, []byte("ERROR")...)
	p = append(p, 0, 'C')
	p = append(p, []byte(code)...)
	p = append(p, 0, 'M')
	p = append(p, []byte(msg)...)
	p = append(p, 0, 0)
	return writeMessage(w, 'E', p)
}

type col struct {
	name string
	oid  uint32
	size int16
}

func rowDescription(w io.Writer, cols []col) error { return rowDescriptionWithFormats(w, cols, nil) }

func rowDescriptionWithFormats(w io.Writer, cols []col, formats []int16) error {
	var p []byte
	p = appendU16(p, uint16(len(cols)))
	for i, c := range cols {
		p = append(p, []byte(c.name)...)
		p = append(p, 0)
		p = appendU32(p, 0)
		p = appendU16(p, 0)
		p = appendU32(p, c.oid)
		p = appendU16(p, uint16(c.size))
		p = appendU32(p, ^uint32(0))
		format := int16(0)
		if len(formats) == 1 {
			format = formats[0]
		} else if i < len(formats) {
			format = formats[i]
		}
		p = appendU16(p, uint16(format))
	}
	return writeMessage(w, 'T', p)
}

func dataRow(w io.Writer, vals []*string) error { return dataRowWithFormats(w, nil, vals, nil) }

func dataRowWithFormats(w io.Writer, cols []col, vals []*string, formats []int16) error {
	p := appendU16(nil, uint16(len(vals)))
	for i, v := range vals {
		if v == nil {
			p = appendU32(p, ^uint32(0))
			continue
		}
		format := int16(0)
		if len(formats) == 1 {
			format = formats[0]
		} else if i < len(formats) {
			format = formats[i]
		}
		var b []byte
		if format == 1 && i < len(cols) {
			b = encodeBinary(cols[i].oid, *v)
		} else {
			b = []byte(*v)
		}
		p = appendU32(p, uint32(len(b)))
		p = append(p, b...)
	}
	return writeMessage(w, 'D', p)
}

func encodeBinary(oid uint32, v string) []byte {
	switch oid {
	case 16: // bool
		if strings.EqualFold(v, "true") || v == "t" || v == "1" {
			return []byte{1}
		}
		return []byte{0}
	case 20: // int8
		n, _ := strconv.ParseInt(v, 10, 64)
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(n))
		return b
	case 23, 26, 28: // int4 / oid / xid
		n, _ := strconv.ParseUint(v, 10, 32)
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(n))
		return b
	case 3220: // pg_lsn
		n, _ := parseLSN(v)
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, n)
		return b
	default:
		return []byte(v)
	}
}

func appendU16(p []byte, v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return append(p, b...)
}
func appendU32(p []byte, v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return append(p, b...)
}

func wantsExportSnapshot(q string) bool {
	u := strings.ToUpper(q)
	return !strings.Contains(u, "NOEXPORT_SNAPSHOT") && !regexp.MustCompile(`(?i)SNAPSHOT\s+'NOTHING'`).MatchString(q)
}

func snapshotUseRequested(q string) bool {
	u := strings.ToUpper(q)
	return strings.Contains(u, "USE_SNAPSHOT") || regexp.MustCompile(`(?i)SNAPSHOT\s+'USE'`).MatchString(q)
}

func failoverRequested(q string) bool {
	// PostgreSQL boolean generic options may omit an explicit value, and current
	// Debezium emits `( FAILOVER )` for PG17+ failover slots. Explicit false wins.
	if regexp.MustCompile(`(?i)\bFAILOVER(?:\s+|\s*=\s*)(FALSE|OFF|NO|0)\b`).MatchString(q) {
		return false
	}
	return regexp.MustCompile(`(?i)\bFAILOVER\b`).MatchString(q)
}

func twoPhaseRequested(q string) bool {
	if regexp.MustCompile(`(?i)\bTWO_PHASE(?:\s+|\s*=\s*)(FALSE|OFF|NO|0)\b`).MatchString(q) {
		return false
	}
	return regexp.MustCompile(`(?i)\bTWO_PHASE\b`).MatchString(q)
}

func (s *Server) sharedMode() bool { return strings.TrimSpace(s.SharedUpstreamSlot) != "" }
func (s *Server) sourceSlotFor(virtual string) string {
	if s.sharedMode() {
		return s.SharedUpstreamSlot
	}
	return virtual
}
func (s *Server) canonicalOptions(requested string) (string, error) {
	if !s.sharedMode() {
		return requested, nil
	}
	want := strings.TrimSpace(s.SharedStartOptions)
	if want == "" {
		return "", fmt.Errorf("shared_upstream_slot requires shared_start_options")
	}
	a, err := parsePGOutputOptions("START_REPLICATION SLOT x LOGICAL 0/0 (" + want + ")")
	if err != nil {
		return "", err
	}
	b, err := parsePGOutputOptions("START_REPLICATION SLOT x LOGICAL 0/0 (" + requested + ")")
	if err != nil {
		return "", err
	}
	if a.normalized() != b.normalized() {
		return "", fmt.Errorf("shared slot requires canonical pgoutput options %q; client requested %q", a.normalized(), b.normalized())
	}
	return a.normalized(), nil
}

func (s *Server) upstreamConfig(slot string) upstream.Config {
	user := s.UpstreamUser
	if user == "" {
		user = "postgres"
	}
	db := s.UpstreamDatabase
	if db == "" {
		db = s.dbName()
	}
	expectedID, _, _, _ := s.Store.SourceIdentity()
	return upstream.Config{Addr: s.UpstreamReplicationAddr, User: user, Password: s.UpstreamPassword, Database: db, Slot: slot, TLSMode: s.UpstreamTLSMode, TLSCAFile: s.UpstreamTLSCAFile, TLSClientCertFile: s.UpstreamTLSClientCertFile, TLSClientKeyFile: s.UpstreamTLSClientKeyFile, ExpectedSystemID: expectedID}
}

func (s *Server) upstreamSQLConfig(startupParams map[string]string) upstream.Config {
	user := s.UpstreamUser
	if user == "" {
		user = startupParams["user"]
	}
	db := s.UpstreamDatabase
	if db == "" {
		db = startupParams["database"]
	}
	return upstream.Config{Addr: s.UpstreamSQLAddr, User: user, Password: s.UpstreamPassword, Database: db, TLSMode: s.UpstreamTLSMode, TLSCAFile: s.UpstreamTLSCAFile, TLSClientCertFile: s.UpstreamTLSClientCertFile, TLSClientKeyFile: s.UpstreamTLSClientKeyFile}
}

func (s *Server) releaseSnapshotLease(slot string) {
	s.leaseMu.Lock()
	lease := s.leases[slot]
	delete(s.leases, slot)
	s.leaseMu.Unlock()
	if lease != nil {
		_ = lease.Close()
	}
}

func (s *Server) ensureUpstream(slot, startOptions string) error {
	canonical, err := s.canonicalOptions(startOptions)
	if err != nil {
		return err
	}
	startOptions = canonical
	sourceSlot := s.sourceSlotFor(slot)
	if err := s.Store.BindStream(sourceSlot, startOptions); err != nil {
		return err
	}
	if s.UpstreamReplicationAddr == "" {
		return nil
	}
	s.releaseSnapshotLease(slot)
	s.upstreamMu.Lock()
	if s.upstreams == nil {
		s.upstreams = map[string]runningUpstream{}
	}
	if existing, ok := s.upstreams[sourceSlot]; ok {
		s.upstreamMu.Unlock()
		if existing.startOptions != startOptions {
			return fmt.Errorf("source slot %q is already streaming with different pgoutput options", sourceSlot)
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.upstreams[sourceSlot] = runningUpstream{cancel: cancel, done: done, startOptions: startOptions}
	s.upstreamMu.Unlock()
	cfg := s.upstreamConfig(sourceSlot)
	cfg.StartOptions = startOptions
	client := &upstream.Client{Config: cfg, Store: s.Store, OnReady: func(v bool) {
		s.upstreamReady.Store(v)
		if v {
			s.upstreamStatusMu.Lock()
			s.lastUpstreamError = ""
			s.upstreamStatusMu.Unlock()
		}
	}, OnSystemInfo: func(info upstream.SystemInfo) error {
		return s.Store.BindSourceIdentity(info.SystemID, info.DBName, info.Timeline)
	}}
	go func() {
		defer close(done)
		defer func() { s.upstreamMu.Lock(); delete(s.upstreams, sourceSlot); s.upstreamMu.Unlock() }()
		backoff := 100 * time.Millisecond
		for {
			e := client.Run(ctx)
			if ctx.Err() != nil {
				return
			}
			s.upstreamStatusMu.Lock()
			if e != nil {
				s.lastUpstreamError = e.Error()
			}
			s.upstreamStatusMu.Unlock()
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			if backoff < 5*time.Second {
				backoff *= 2
				if backoff > 5*time.Second {
					backoff = 5 * time.Second
				}
			}
		}
	}()
	return nil
}

func (s *Server) dropProtectedSlot(slot string) error {
	if info, ok := s.Store.SlotInfo(slot); ok && info.Active {
		return fmt.Errorf("slot is active")
	}
	s.releaseSnapshotLease(slot)
	if !s.sharedMode() {
		s.stopUpstream(slot)
		if s.UpstreamReplicationAddr != "" {
			if err := upstream.DropReplicationSlot(s.upstreamConfig(slot), slot); err != nil {
				return err
			}
		}
	}
	if err := s.Store.DropSlot(slot); err != nil {
		return err
	}
	if s.sharedMode() {
		if len(s.Store.Slots()) == 0 {
			source := s.SharedUpstreamSlot
			s.stopUpstream(source)
			if s.UpstreamReplicationAddr != "" {
				if err := upstream.DropReplicationSlot(s.upstreamConfig(source), source); err != nil {
					return err
				}
			}
			return s.Store.ClearStreamBinding(source)
		}
		return nil
	}
	return s.Store.ClearStreamBinding(slot)
}

func (s *Server) stopUpstream(slot string) {
	s.upstreamMu.Lock()
	r, ok := s.upstreams[slot]
	s.upstreamMu.Unlock()
	if !ok {
		return
	}
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(time.Second):
	}
}

func (s *Server) UpstreamError() string {
	s.upstreamStatusMu.RLock()
	defer s.upstreamStatusMu.RUnlock()
	return s.lastUpstreamError
}

// Ready reports whether a bound protected stream currently has a live
// upstream PostgreSQL CopyBoth session. An unbound fresh instance is ready to
// accept its first connector; once bound, source connectivity is required.
func (s *Server) Ready() bool {
	_, _, bound := s.Store.StreamBinding()
	return !bound || s.upstreamReady.Load()
}

// ResumeBoundUpstream restarts a previously established protected stream from
// persisted metadata. It is called on process startup so consumer downtime and
// firewall restarts remain independent failure domains.
func (s *Server) ResumeBoundUpstream() error {
	slot, opts, ok := s.Store.StreamBinding()
	if !ok {
		return nil
	}
	return s.ensureUpstream(slot, opts)
}

// Compact reclaims relay history only when the protected consumer is fully caught
// up. The hidden pgoutput connection is stopped first and restarted afterwards,
// which resets PostgreSQL's relation/type metadata cache so future row changes
// carry fresh metadata after the historical prefix has been removed.
func (s *Server) Compact() error {
	streamSlot, opts, bound := s.Store.StreamBinding()
	if bound {
		s.stopUpstream(streamSlot)
	}
	if err := s.Store.RollbackUnsafeTail(); err != nil {
		return err
	}
	if err := s.Store.CompactAllCaughtUp(); err != nil {
		if bound {
			_ = s.ensureUpstream(streamSlot, opts)
		}
		return err
	}
	if bound {
		return s.ensureUpstream(streamSlot, opts)
	}
	return nil
}

func (s *Server) Close() {
	s.upstreamMu.Lock()
	var running []runningUpstream
	for _, r := range s.upstreams {
		running = append(running, r)
	}
	s.upstreamMu.Unlock()
	for _, r := range running {
		r.cancel()
	}
	s.leaseMu.Lock()
	var leases []*upstream.SlotLease
	for _, l := range s.leases {
		leases = append(leases, l)
	}
	s.leases = nil
	s.leaseMu.Unlock()
	for _, l := range leases {
		_ = l.Close()
	}
}

func (s *Server) identify(w io.Writer) error {
	systemID, db, timeline, ok := s.Store.SourceIdentity()
	xlog := s.Store.SourceSafeLSN()
	if !ok && s.UpstreamReplicationAddr != "" {
		info, err := upstream.IdentifySystem(s.upstreamConfig(""))
		if err != nil {
			return fmt.Errorf("identify source PostgreSQL: %w", err)
		}
		if err := s.Store.BindSourceIdentity(info.SystemID, info.DBName, info.Timeline); err != nil {
			return err
		}
		systemID, db, timeline, ok = info.SystemID, info.DBName, info.Timeline, true
		if xlog == 0 {
			xlog = info.XLogPos
		}
	}
	if !ok {
		systemID = s.systemID()
		timeline = 1
	}
	if db == "" {
		db = s.dbName()
	}
	if timeline == 0 {
		timeline = 1
	}
	if err := rowDescription(w, []col{{"systemid", 25, -1}, {"timeline", 20, 8}, {"xlogpos", 25, -1}, {"dbname", 25, -1}}); err != nil {
		return err
	}
	a, b, c, d := systemID, strconv.FormatUint(uint64(timeline), 10), FormatLSN(xlog), db
	if err := dataRow(w, []*string{&a, &b, &c, &d}); err != nil {
		return err
	}
	if err := commandComplete(w, "IDENTIFY_SYSTEM"); err != nil {
		return err
	}
	return ready(w)
}

func (s *Server) createSlot(w io.Writer, name, plugin string, exportSnapshot, failover, twoPhase bool) error {
	if !strings.EqualFold(plugin, "pgoutput") {
		_ = errorResponse(w, "0A000", "pgfirewall supports pgoutput only")
		_ = ready(w)
		return nil
	}
	if _, exists := s.Store.SlotInfo(name); exists {
		_ = errorResponse(w, "42710", fmt.Sprintf("slot %q already exists", name))
		_ = ready(w)
		return nil
	}
	consistent := s.Store.SourceSafeLSN()
	var snapshot *string
	var lease *upstream.SlotLease
	if s.UpstreamReplicationAddr != "" {
		sourceSlot := s.sourceSlotFor(name)
		_, _, bound := s.Store.StreamBinding()
		createSource := !s.sharedMode() || !bound
		leaseSlot := sourceSlot
		transient := false
		if s.sharedMode() && bound && exportSnapshot {
			leaseSlot = fmt.Sprintf("pgfw_boot_%x", s.snapshotSeq.Add(1))
			createSource = true
			transient = true
		}
		if createSource {
			cfg := s.upstreamConfig(leaseSlot)
			var err error
			lease, err = upstream.CreateLogicalSlotLease(cfg, leaseSlot, upstream.CreateSlotOptions{ExportSnapshot: exportSnapshot, Failover: failover && !transient, TwoPhase: twoPhase, Temporary: transient})
			if err != nil {
				_ = errorResponse(w, "08006", "source slot creation failed: "+err.Error())
				_ = ready(w)
				return nil
			}
			if err = s.Store.BindSourceIdentity(lease.SystemInfo.SystemID, lease.SystemInfo.DBName, lease.SystemInfo.Timeline); err != nil {
				_ = lease.Close()
				_ = errorResponse(w, "55000", "source identity binding failed: "+err.Error())
				_ = ready(w)
				return nil
			}
			consistent = lease.ConsistentPoint
			if s.Store.BaseLSN() == 0 && s.Store.SourceSafeLSN() == 0 {
				if err = s.Store.InitializeBaseLSN(consistent); err != nil {
					_ = lease.Close()
					_ = errorResponse(w, "XX000", err.Error())
					_ = ready(w)
					return nil
				}
			} else if !s.sharedMode() && s.Store.SourceSafeLSN() != consistent {
				_ = lease.Close()
				_ = errorResponse(w, "0A000", fmt.Sprintf("relay already bound to source position %s; new slot starts at %s", FormatLSN(s.Store.SourceSafeLSN()), FormatLSN(consistent)))
				_ = ready(w)
				return nil
			}
			if exportSnapshot {
				if lease.SnapshotName == "" {
					_ = lease.Close()
					_ = errorResponse(w, "XX000", "source did not export requested snapshot")
					_ = ready(w)
					return nil
				}
				t := lease.SnapshotName
				snapshot = &t
			}
			if transient {
				deadline := time.Now().Add(30 * time.Second)
				for s.Store.SourceSafeLSN() < consistent && time.Now().Before(deadline) {
					time.Sleep(20 * time.Millisecond)
				}
				if s.Store.SourceSafeLSN() < consistent {
					_ = lease.Close()
					_ = errorResponse(w, "57014", fmt.Sprintf("shared stream has not reached snapshot consistent point %s; retry after source activity or use NOEXPORT_SNAPSHOT", FormatLSN(consistent)))
					_ = ready(w)
					return nil
				}
			}
		} else {
			consistent = s.Store.SourceSafeLSN()
		}
	} else if exportSnapshot {
		t := s.newSnapshot(name, consistent)
		snapshot = &t
	}
	if consistent > s.Store.SourceSafeLSN() {
		consistent = s.Store.SourceSafeLSN()
	}
	if err := s.Store.CreateSlotWithAttrs(name, consistent, relay.SlotAttributes{Plugin: "pgoutput", TwoPhase: twoPhase, Failover: failover}); err != nil {
		if lease != nil {
			_ = lease.Close()
		}
		_ = errorResponse(w, "42710", err.Error())
		_ = ready(w)
		return nil
	}
	if lease != nil && exportSnapshot {
		s.leaseMu.Lock()
		if s.leases == nil {
			s.leases = map[string]*upstream.SlotLease{}
		}
		s.leases[name] = lease
		s.leaseMu.Unlock()
	} else if lease != nil {
		_ = lease.Close()
	}
	if err := rowDescription(w, []col{{"slot_name", 25, -1}, {"consistent_point", 25, -1}, {"snapshot_name", 25, -1}, {"output_plugin", 25, -1}}); err != nil {
		return err
	}
	cp, outPlugin := FormatLSN(consistent), "pgoutput"
	if err := dataRow(w, []*string{&name, &cp, snapshot, &outPlugin}); err != nil {
		return err
	}
	if err := commandComplete(w, "CREATE_REPLICATION_SLOT"); err != nil {
		return err
	}
	return ready(w)
}

func (s *Server) newSnapshot(slot string, lsn uint64) string {
	seq := s.snapshotSeq.Add(1)
	name := fmt.Sprintf("pgfirewall_%s_%d", slot, seq)
	s.snapshotMu.Lock()
	if s.snapshots == nil {
		s.snapshots = map[string]uint64{}
	}
	s.snapshots[name] = lsn
	s.snapshotMu.Unlock()
	return name
}

func (s *Server) hasSnapshot(name string) bool {
	s.snapshotMu.RLock()
	defer s.snapshotMu.RUnlock()
	_, ok := s.snapshots[name]
	return ok
}

func copyBoth(w io.Writer) error { return writeMessage(w, 'W', []byte{0, 0, 0}) }

func (s *Server) stream(c net.Conn, br *bufio.Reader, slot string, requested uint64) error {
	cur, ok := s.Store.SlotLSN(slot)
	if !ok {
		return fmt.Errorf("unknown slot %q", slot)
	}
	// PostgreSQL starts from max(requested, confirmed_flush_lsn), but START
	// REPLICATION itself does not advance confirmed_flush_lsn. Only downstream
	// standby feedback does that.
	sendCursor := requested
	if cur > sendCursor {
		sendCursor = cur
	}
	if sendCursor > s.Store.SourceSafeLSN() {
		return fmt.Errorf("requested starting point %s is ahead of durable relay position %s", FormatLSN(sendCursor), FormatLSN(s.Store.SourceSafeLSN()))
	}
	// LSN is the PostgreSQL durability/progress coordinate. Relay sequence is
	// the transport-order coordinate. pgoutput Relation/Type frames can carry
	// LSN 0, so an in-session reader must advance by sequence, not LSN.
	sendSeq := s.Store.StartSeqAfterLSN(sendCursor)
	if err := s.Store.SetSlotActive(slot, true); err != nil {
		return err
	}
	defer s.Store.SetSlotActive(slot, false)
	if err := copyBoth(c); err != nil {
		return err
	}

	lastKeepalive := time.Now()
	compactGen := s.Store.CompactGeneration()
	for {
		// Compaction restarts relay sequence numbering, which strands the cursor
		// this session is holding: every subsequent read would come back empty
		// while the consumer looks healthy. Re-resolve from the LSN instead,
		// which is stable across compaction.
		if gen := s.Store.CompactGeneration(); gen != compactGen {
			compactGen = gen
			sendSeq = s.Store.StartSeqAfterLSN(sendCursor)
		}
		recs, err := s.Store.ReadCommittedFromSeq(sendSeq, 64)
		if err != nil {
			return err
		}
		for _, r := range recs {
			p := make([]byte, 25+len(r.Payload))
			p[0] = 'w'
			binary.BigEndian.PutUint64(p[1:9], r.LSN)
			binary.BigEndian.PutUint64(p[9:17], r.EndLSN)
			binary.BigEndian.PutUint64(p[17:25], uint64(pgMicros(time.Now())))
			copy(p[25:], r.Payload)
			if err := writeMessage(c, 'd', p); err != nil {
				return err
			}
			sendSeq = r.Seq
			if r.EndLSN != 0 && r.EndLSN > sendCursor {
				sendCursor = r.EndLSN
			}
		}
		if len(recs) == 0 && time.Since(lastKeepalive) >= time.Second {
			// Primary keepalive message: walEnd, serverTime, replyRequested.
			p := make([]byte, 1+8+8+1)
			p[0] = 'k'
			binary.BigEndian.PutUint64(p[1:9], s.Store.SourceSafeLSN())
			binary.BigEndian.PutUint64(p[9:17], uint64(pgMicros(time.Now())))
			p[17] = 1
			if err := writeMessage(c, 'd', p); err != nil {
				return err
			}
			lastKeepalive = time.Now()
		}

		_ = c.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		typ, p, err := readMessage(br)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			_ = c.SetReadDeadline(time.Time{})
			time.Sleep(10 * time.Millisecond)
			continue
		}
		_ = c.SetReadDeadline(time.Time{})
		if err != nil {
			return err
		}
		switch typ {
		case 'd':
			if len(p) >= 1+8*4+1 && p[0] == 'r' {
				flush := binary.BigEndian.Uint64(p[9:17])
				// Never let a client acknowledge bytes the firewall did not deliver.
				if flush > sendCursor {
					flush = sendCursor
				}
				if flush > s.Store.SourceSafeLSN() {
					flush = s.Store.SourceSafeLSN()
				}
				if err := s.Store.Ack(slot, flush); err != nil {
					return err
				}
			}
		case 'c', 'X':
			return nil
		}
	}
}

// --- SQL virtualization ----------------------------------------------------

type sqlResult struct {
	cols []col
	rows [][]*string
	tag  string
}

var allSlotCols = []col{
	{"slot_name", 25, -1},
	{"plugin", 25, -1},
	{"slot_type", 25, -1},
	{"datoid", 26, 4},
	{"database", 19, 64},
	{"temporary", 16, 1},
	{"active", 16, 1},
	{"active_pid", 23, 4},
	{"xmin", 28, 4},
	{"catalog_xmin", 28, 4},
	{"restart_lsn", 3220, 8},
	{"confirmed_flush_lsn", 3220, 8},
	{"wal_status", 25, -1},
	{"safe_wal_size", 20, 8},
	{"two_phase", 16, 1},
	{"conflicting", 16, 1},
	{"invalidation_reason", 25, -1},
	{"failover", 16, 1},
	{"synced", 16, 1},
	{"inactive_since", 1184, 8},
}

func strp(s string) *string { return &s }

func (s *Server) virtualSQL(q string, params []*string) (sqlResult, bool, error) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(q, ";"))
	lower := strings.ToLower(trimmed)

	if strings.Contains(lower, "from pg_replication_slots") {
		cols := slotProjection(trimmed)
		name, db, plugin := slotLookupArgs(trimmed, params)
		res := sqlResult{cols: cols, tag: "SELECT 0"}
		if name == "" { // Describe/shape request.
			return res, true, nil
		}
		info, ok := s.Store.SlotInfo(name)
		if !ok || (db != "" && db != s.dbName()) || (plugin != "" && !strings.EqualFold(plugin, "pgoutput")) {
			return res, true, nil
		}
		values := slotValues(info, s.dbName())
		row := make([]*string, 0, len(cols))
		for _, c := range cols {
			row = append(row, values[c.name])
		}
		res.rows = append(res.rows, row)
		res.tag = "SELECT 1"
		return res, true, nil
	}

	if strings.Contains(lower, "pg_logical_slot_peek_binary_changes") {
		name, _ := functionOneArg(trimmed, params)
		if name == "" {
			return sqlResult{cols: []col{{"count", 20, 8}}, tag: "SELECT 0"}, true, nil
		}
		pos, ok := s.Store.SlotLSN(name)
		if !ok {
			return sqlResult{}, true, sqlErr{"42704", fmt.Sprintf("replication slot %q does not exist", name)}
		}
		count := strconv.Itoa(s.Store.CountCommittedAfterLSN(pos))
		// Fivetran's setup test requests count(*). Keep this path exact and
		// non-consuming; arbitrary peek row projections are intentionally passed
		// through only when they do not target a protected virtual slot.
		if strings.Contains(lower, "count(") {
			return sqlResult{cols: []col{{"count", 20, 8}}, rows: [][]*string{{&count}}, tag: "SELECT 1"}, true, nil
		}
		return sqlResult{}, true, sqlErr{"0A000", "protected virtual slots support non-consuming pg_logical_slot_peek_binary_changes only through count(*) compatibility probes"}
	}

	if strings.Contains(lower, "pg_replication_slot_advance") {
		name, targetText := functionTwoArgs(trimmed, params)
		if name == "" || targetText == "" {
			return sqlResult{cols: []col{{"slot_name", 25, -1}, {"end_lsn", 3220, 8}}, tag: "SELECT 0"}, true, nil
		}
		target, err := parseLSN(targetText)
		if err != nil {
			return sqlResult{}, true, sqlErr{"22023", err.Error()}
		}
		advanced, err := s.Store.AdvanceSlot(name, target)
		if err != nil {
			return sqlResult{}, true, sqlErr{"55000", err.Error()}
		}
		end := FormatLSN(advanced)
		return sqlResult{
			cols: []col{{"slot_name", 25, -1}, {"end_lsn", 3220, 8}},
			rows: [][]*string{{strp(name), strp(end)}},
			tag:  "SELECT 1",
		}, true, nil
	}

	if strings.Contains(lower, "pg_drop_replication_slot") {
		name, _ := functionOneArg(trimmed, params)
		if name == "" {
			return sqlResult{cols: []col{{"pg_drop_replication_slot", 2278, 4}}, tag: "SELECT 0"}, true, nil
		}
		if err := s.dropProtectedSlot(name); err != nil {
			return sqlResult{}, true, sqlErr{"55006", err.Error()}
		}
		return sqlResult{cols: []col{{"pg_drop_replication_slot", 2278, 4}}, rows: [][]*string{{nil}}, tag: "SELECT 1"}, true, nil
	}

	if strings.HasPrefix(lower, "set transaction snapshot") {
		if s.UpstreamReplicationAddr != "" {
			return sqlResult{}, false, nil
		}
		m := literalRE.FindStringSubmatch(trimmed)
		if len(m) != 2 || !s.hasSnapshot(m[1]) {
			return sqlResult{}, true, sqlErr{"22023", "unknown or expired exported snapshot"}
		}
		return sqlResult{tag: "SET"}, true, nil
	}

	if lower == "show server_version_num" {
		v := s.serverVersionNum()
		return sqlResult{cols: []col{{"server_version_num", 25, -1}}, rows: [][]*string{{&v}}, tag: "SHOW"}, true, nil
	}
	if isSingleExpressionSelect(lower, "current_database()") {
		v := s.dbName()
		return sqlResult{cols: []col{{"current_database", 19, 64}}, rows: [][]*string{{&v}}, tag: "SELECT 1"}, true, nil
	}
	if strings.Contains(lower, "pg_is_in_recovery()") || strings.Contains(lower, "pg_current_wal_lsn()") || strings.Contains(lower, "pg_current_xlog_location()") {
		// These describe the real PostgreSQL server, not virtual slot state. Never
		// synthesize them when a source is configured; Debezium uses them to make
		// version/topology decisions. Offline protocol tests retain deterministic
		// fallbacks only when no upstream exists.
		if s.UpstreamSQLAddr != "" {
			return sqlResult{}, false, nil
		}
		if strings.Contains(lower, "pg_is_in_recovery()") {
			v := "false"
			return sqlResult{cols: []col{{"pg_is_in_recovery", 16, 1}}, rows: [][]*string{{&v}}, tag: "SELECT 1"}, true, nil
		}
		v := FormatLSN(s.Store.SourceSafeLSN())
		return sqlResult{cols: []col{{"pg_current_wal_lsn", 3220, 8}}, rows: [][]*string{{&v}}, tag: "SELECT 1"}, true, nil
	}

	return sqlResult{}, false, nil
}

type sqlErr struct {
	state string
	msg   string
}

func (e sqlErr) Error() string { return e.msg }
func sqlState(err error) string {
	if e, ok := err.(sqlErr); ok {
		return e.state
	}
	return "XX000"
}

func slotProjection(q string) []col {
	lower := strings.ToLower(q)
	from := strings.Index(lower, " from pg_replication_slots")
	if from < 0 {
		return allSlotCols
	}
	selectPart := strings.TrimSpace(q[len("select"):from])
	if selectPart == "*" {
		return allSlotCols
	}
	byName := map[string]col{}
	for _, c := range allSlotCols {
		byName[c.name] = c
	}
	var out []col
	for _, raw := range strings.Split(selectPart, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if c, ok := byName[name]; ok {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return allSlotCols
	}
	return out
}

func slotValues(info relay.SlotInfo, db string) map[string]*string {
	active := "false"
	var activePID *string
	if info.Active {
		active = "true"
		p := "777"
		activePID = &p
	}
	confirmed := FormatLSN(info.ConfirmedFlushLSN)
	restart := FormatLSN(info.RestartLSN)
	m := map[string]*string{
		"slot_name":           strp(info.Name),
		"plugin":              strp(info.Plugin),
		"slot_type":           strp("logical"),
		"datoid":              strp("1"),
		"database":            strp(db),
		"temporary":           strp("false"),
		"active":              strp(active),
		"active_pid":          activePID,
		"xmin":                nil,
		"catalog_xmin":        strp("1"),
		"restart_lsn":         &restart,
		"confirmed_flush_lsn": &confirmed,
		"wal_status":          strp("reserved"),
		"safe_wal_size":       nil,
		"two_phase":           strp(strconv.FormatBool(info.TwoPhase)),
		"conflicting":         strp("false"),
		"invalidation_reason": nil,
		"failover":            strp(strconv.FormatBool(info.Failover)),
		"synced":              strp("false"),
		"inactive_since":      nil,
	}
	return m
}

func slotLookupArgs(q string, params []*string) (name, db, plugin string) {
	if len(params) >= 3 && params[0] != nil && params[1] != nil && params[2] != nil {
		return *params[0], *params[1], *params[2]
	}
	lower := strings.ToLower(q)
	for _, spec := range []struct {
		needle string
		out    *string
	}{{"slot_name", &name}, {"database", &db}, {"plugin", &plugin}} {
		re := regexp.MustCompile(`(?i)` + spec.needle + `\s*=\s*'([^']*)'`)
		if m := re.FindStringSubmatch(lower); len(m) == 2 {
			*spec.out = m[1]
		}
	}
	return
}

func functionTwoArgs(q string, params []*string) (string, string) {
	if len(params) >= 2 && params[0] != nil && params[1] != nil {
		return *params[0], *params[1]
	}
	m := literalRE.FindAllStringSubmatch(q, -1)
	if len(m) >= 2 {
		return m[0][1], m[1][1]
	}
	return "", ""
}

func functionOneArg(q string, params []*string) (string, bool) {
	if len(params) >= 1 && params[0] != nil {
		return *params[0], true
	}
	m := literalRE.FindStringSubmatch(q)
	if len(m) == 2 {
		return m[1], true
	}
	return "", false
}

func writeSQLResult(w io.Writer, res sqlResult, formats []int16) error {
	if len(res.cols) > 0 {
		if err := rowDescriptionWithFormats(w, res.cols, formats); err != nil {
			return err
		}
	}
	return writeRowsAndComplete(w, res, formats)
}

func writeRowsAndComplete(w io.Writer, res sqlResult, formats []int16) error {
	for _, row := range res.rows {
		if err := dataRowWithFormats(w, res.cols, row, formats); err != nil {
			return err
		}
	}
	tag := res.tag
	if tag == "" {
		tag = "SELECT 0"
	}
	return commandComplete(w, tag)
}

func parameterDescription(w io.Writer, oids []uint32) error {
	p := appendU16(nil, uint16(len(oids)))
	for _, oid := range oids {
		p = appendU32(p, oid)
	}
	return writeMessage(w, 't', p)
}

func parseCString(p []byte, pos *int) (string, error) {
	start := *pos
	for *pos < len(p) && p[*pos] != 0 {
		*pos++
	}
	if *pos >= len(p) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(p[start:*pos])
	*pos++
	return s, nil
}

func parseParse(p []byte) (string, string, []uint32, error) {
	pos := 0
	name, err := parseCString(p, &pos)
	if err != nil {
		return "", "", nil, err
	}
	q, err := parseCString(p, &pos)
	if err != nil {
		return "", "", nil, err
	}
	if pos+2 > len(p) {
		return "", "", nil, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	oids := make([]uint32, n)
	for i := 0; i < n; i++ {
		if pos+4 > len(p) {
			return "", "", nil, io.ErrUnexpectedEOF
		}
		oids[i] = binary.BigEndian.Uint32(p[pos : pos+4])
		pos += 4
	}
	return name, q, oids, nil
}

func parseBind(p []byte) (portal, stmt string, params []*string, resultFormats []int16, err error) {
	pos := 0
	if portal, err = parseCString(p, &pos); err != nil {
		return
	}
	if stmt, err = parseCString(p, &pos); err != nil {
		return
	}
	if pos+2 > len(p) {
		err = io.ErrUnexpectedEOF
		return
	}
	nFormats := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	formats := make([]int16, nFormats)
	for i := range formats {
		if pos+2 > len(p) {
			err = io.ErrUnexpectedEOF
			return
		}
		formats[i] = int16(binary.BigEndian.Uint16(p[pos : pos+2]))
		pos += 2
	}
	if pos+2 > len(p) {
		err = io.ErrUnexpectedEOF
		return
	}
	nParams := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	params = make([]*string, nParams)
	for i := 0; i < nParams; i++ {
		if pos+4 > len(p) {
			err = io.ErrUnexpectedEOF
			return
		}
		ln := int32(binary.BigEndian.Uint32(p[pos : pos+4]))
		pos += 4
		if ln == -1 {
			continue
		}
		if ln < 0 || pos+int(ln) > len(p) {
			err = io.ErrUnexpectedEOF
			return
		}
		v := string(p[pos : pos+int(ln)])
		pos += int(ln)
		// String parameters use the same UTF-8 bytes in text and binary modes.
		_ = formats
		params[i] = &v
	}
	if pos+2 > len(p) {
		err = io.ErrUnexpectedEOF
		return
	}
	nRF := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	resultFormats = make([]int16, nRF)
	for i := range resultFormats {
		if pos+2 > len(p) {
			err = io.ErrUnexpectedEOF
			return
		}
		resultFormats[i] = int16(binary.BigEndian.Uint16(p[pos : pos+2]))
		pos += 2
	}
	return
}

func parseDescribe(p []byte) (byte, string, error) {
	if len(p) < 2 {
		return 0, "", io.ErrUnexpectedEOF
	}
	kind := p[0]
	pos := 1
	name, err := parseCString(p, &pos)
	return kind, name, err
}

func parseExecute(p []byte) (string, uint32, error) {
	pos := 0
	name, err := parseCString(p, &pos)
	if err != nil {
		return "", 0, err
	}
	if pos+4 > len(p) {
		return "", 0, io.ErrUnexpectedEOF
	}
	return name, binary.BigEndian.Uint32(p[pos : pos+4]), nil
}

func pgMicros(t time.Time) int64 {
	return t.UTC().Sub(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)).Microseconds()
}

func FormatLSN(v uint64) string { return fmt.Sprintf("%X/%08X", v>>32, uint32(v)) }
func parseLSN(s string) (uint64, error) {
	p := strings.Split(s, "/")
	if len(p) != 2 {
		return 0, fmt.Errorf("bad lsn %q", s)
	}
	hi, e := strconv.ParseUint(p[0], 16, 32)
	if e != nil {
		return 0, e
	}
	lo, e := strconv.ParseUint(p[1], 16, 32)
	if e != nil {
		return 0, e
	}
	return hi<<32 | lo, nil
}
