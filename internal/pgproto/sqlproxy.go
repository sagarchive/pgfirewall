package pgproto

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"pgfirewall/internal/upstream"
)

// sqlProxy is a deliberately small protocol passthrough. It
// proves the architectural point that the firewall can intercept only slot
// control-plane traffic while leaving arbitrary application/snapshot SQL to
// the real PostgreSQL server. It currently supports trust/AuthenticationOk;
// production needs TLS/SCRAM and cancellation routing.
type sqlProxy struct {
	conn         net.Conn
	br           *bufio.Reader
	cfg          upstream.Config
	info         upstream.SessionInfo
	lastTxStatus byte // last transaction-status byte PostgreSQL reported in ReadyForQuery ('I'/'T'/'E')
}

func proxyStartupParams(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		switch strings.ToLower(k) {
		case "user", "database", "replication", "password":
			continue
		}
		out[k] = v
	}
	return out
}

func openSQLProxy(cfg upstream.Config, startupParams map[string]string) (*sqlProxy, error) {
	if cfg.Addr == "" {
		return nil, fmt.Errorf("upstream SQL address is not configured")
	}
	if cfg.User == "" {
		cfg.User = startupParams["user"]
	}
	if cfg.Database == "" {
		cfg.Database = startupParams["database"]
	}
	cfg.StartupParams = proxyStartupParams(startupParams)
	c, br, info, err := upstream.ConnectSQLSession(cfg)
	if err != nil {
		return nil, err
	}
	return &sqlProxy{conn: c, br: br, cfg: cfg, info: info, lastTxStatus: 'I'}, nil
}

// openReplicationSQLProxy opens a logical-replication-mode PostgreSQL session
// and is used for ordinary SQL that clients legitimately issue on a
// replication connection (for example SHOW/SELECT/SET and publication DDL).
// PostgreSQL's logical replication mode permits these simple-query commands;
// only replication-slot control commands are virtualized by pgfirewall.
func openReplicationSQLProxy(cfg upstream.Config, startupParams map[string]string) (*sqlProxy, error) {
	if cfg.Addr == "" {
		return nil, fmt.Errorf("upstream replication address is not configured")
	}
	cfg.StartupParams = proxyStartupParams(startupParams)
	c, br, info, err := upstream.ConnectReplicationSession(cfg)
	if err != nil {
		return nil, err
	}
	return &sqlProxy{conn: c, br: br, cfg: cfg, info: info, lastTxStatus: 'I'}, nil
}

func (p *sqlProxy) cancel() error {
	if p == nil {
		return fmt.Errorf("nil SQL proxy")
	}
	return upstream.SendCancel(p.cfg, p.info.BackendPID, p.info.BackendKey)
}

func (p *sqlProxy) close() {
	if p != nil && p.conn != nil {
		_ = p.conn.Close()
	}
}

// relayGrace bounds how long the proxy waits for replies that PostgreSQL has
// not flushed yet. Sync/Flush are what force a flush, so this only has to cover
// the time for an already-flushed message to reach us.
const relayGrace = 50 * time.Millisecond

// forward sends one frontend message upstream and relays the backend messages it
// provokes.
//
// PostgreSQL buffers its replies and only flushes them when it processes Flush
// or Sync. Waiting for a reply after every message therefore deadlocks the
// extended-query cycle: the backend keeps ParseComplete/BindComplete/
// RowDescription in its output buffer while the proxy waits to relay them, and
// the backend waits for the next frontend message (Bind/Execute/Sync) that the
// proxy has not sent yet. A client that pipelines Parse/Bind/Describe/Execute/
// Sync in one batch - any JDBC/ODBC driver - used to hang this way until its own
// connection-validation timeout fired.
//
// Simple queries and Sync both finish their exchange with ReadyForQuery, so
// those are relayed to completion. Everything else is written through, and its
// replies are relayed as they become available (Flush) or on the next Sync.
func (p *sqlProxy) forward(down io.Writer, typ byte, payload []byte) error {
	if err := writeMessage(p.conn, typ, payload); err != nil {
		return err
	}
	switch typ {
	case 'Q', 'S':
		return p.relayUntil(down, 'Z')
	case 'H':
		return p.relayAvailable(down)
	case 'P', 'B', 'D', 'E', 'C', 'X':
		return nil
	default:
		return fmt.Errorf("unsupported SQL proxy frontend message %q", typ)
	}
}

// relayUntil copies backend messages downstream through and including the
// terminal message type.
func (p *sqlProxy) relayUntil(down io.Writer, terminal byte) error {
	for {
		bt, bp, err := readMessage(p.br)
		if err != nil {
			return err
		}
		if err := writeMessage(down, bt, bp); err != nil {
			return err
		}
		if bt == terminal {
			// ReadyForQuery carries a single transaction-status byte. Capture
			// it so virtual answers can mirror the real upstream's state.
			if bt == 'Z' && len(bp) > 0 {
				p.lastTxStatus = bp[0]
			}
			return nil
		}
	}
}

// lastReadyStatus reports the transaction-status byte the real upstream last
// reported in a ReadyForQuery message. It defaults to 'I' (idle) before any
// relayed reply has been seen, matching a freshly connected PostgreSQL.
func (p *sqlProxy) lastReadyStatus() byte {
	if p == nil {
		return 'I'
	}
	return p.lastTxStatus
}

// relayAvailable copies backend messages that are already in flight without
// waiting for new ones. Peek decides whether a message has started arriving, so
// a read timeout can never truncate a partially delivered message.
func (p *sqlProxy) relayAvailable(down io.Writer) error {
	for {
		if err := p.conn.SetReadDeadline(time.Now().Add(relayGrace)); err != nil {
			return err
		}
		_, err := p.br.Peek(1)
		if err := p.conn.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return nil
			}
			return err
		}
		bt, bp, err := readMessage(p.br)
		if err != nil {
			return err
		}
		if err := writeMessage(down, bt, bp); err != nil {
			return err
		}
	}
}
