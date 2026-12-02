package upstream

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// SlotLease is an upstream logical-slot creation session. When SnapshotName is
// non-empty, PostgreSQL guarantees that exported snapshot only while this
// replication connection remains open and no new command is issued. The
// firewall therefore holds this lease across the downstream JDBC snapshot
// import and releases it when downstream starts replication.
type SystemInfo struct {
	SystemID string
	Timeline uint32
	XLogPos  uint64
	DBName   string
}

type SlotLease struct {
	conn            net.Conn
	SlotName        string
	ConsistentPoint uint64
	SnapshotName    string
	OutputPlugin    string
	SystemInfo      SystemInfo
}

func (l *SlotLease) Close() error {
	if l == nil || l.conn == nil {
		return nil
	}
	err := l.conn.Close()
	l.conn = nil
	return err
}

type CreateSlotOptions struct {
	ExportSnapshot bool
	Failover       bool
	TwoPhase       bool
	Temporary      bool
}

// failoverOptionMinVersion is the first PostgreSQL release whose walsender
// accepts the FAILOVER clause of CREATE_REPLICATION_SLOT. PostgreSQL 16 answers
// "unrecognized option: failover" and refuses to create the slot at all, so the
// clause must only be requested when the source actually supports it.
const failoverOptionMinVersion = 170000

// serverVersionNum parses the source's reported server_version_num, returning 0
// when the session did not report one.
func serverVersionNum(params map[string]string) int {
	n, err := strconv.Atoi(strings.TrimSpace(params["server_version_num"]))
	if err != nil {
		return 0
	}
	return n
}

// createSlotQuery renders the CREATE_REPLICATION_SLOT command sent to the
// source. Clauses that default to false are omitted rather than spelled out, so
// the command stays valid for every supported server version; FAILOVER is only
// emitted when it was requested and the source reports PostgreSQL 17 or newer.
func createSlotQuery(slot string, opt CreateSlotOptions, sourceVersionNum int) (string, error) {
	snap := "'nothing'"
	if opt.ExportSnapshot {
		snap = "'export'"
	}
	clauses := []string{"SNAPSHOT " + snap}
	if opt.TwoPhase {
		clauses = append(clauses, "TWO_PHASE true")
	}
	if opt.Failover {
		if sourceVersionNum > 0 && sourceVersionNum < failoverOptionMinVersion {
			return "", fmt.Errorf("source server_version_num=%d does not support CREATE_REPLICATION_SLOT FAILOVER (PostgreSQL 17 or newer required)", sourceVersionNum)
		}
		clauses = append(clauses, "FAILOVER true")
	}
	temporary := ""
	if opt.Temporary {
		temporary = "TEMPORARY "
	}
	return fmt.Sprintf("CREATE_REPLICATION_SLOT %s %sLOGICAL pgoutput (%s)", quoteIdent(slot), temporary, strings.Join(clauses, ", ")), nil
}

// CreateLogicalSlotLease creates a pgoutput slot on the source and, when an
// exported snapshot is requested, keeps the creator replication connection
// alive for the snapshot's lifetime.
func CreateLogicalSlotLease(cfg Config, slot string, opt CreateSlotOptions) (*SlotLease, error) {
	conn, br, session, err := connectModeSession(cfg, true)
	if err != nil {
		return nil, err
	}
	info, err := identifySystemOnConn(conn, br)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if cfg.ExpectedSystemID != "" && info.SystemID != cfg.ExpectedSystemID {
		conn.Close()
		return nil, fmt.Errorf("source system identifier mismatch: got %s want %s", info.SystemID, cfg.ExpectedSystemID)
	}
	q, err := createSlotQuery(slot, opt, serverVersionNum(session.Parameters))
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := writeMessage(conn, 'Q', append([]byte(q), 0)); err != nil {
		conn.Close()
		return nil, err
	}

	var values []*string
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			conn.Close()
			return nil, err
		}
		switch typ {
		case 'D':
			values, err = parseTextDataRow(p)
			if err != nil {
				conn.Close()
				return nil, err
			}
		case 'E':
			conn.Close()
			return nil, fmt.Errorf("upstream CREATE_REPLICATION_SLOT failed: %s", pgErrorMessage(p))
		case 'Z':
			if len(values) < 4 || values[0] == nil || values[1] == nil {
				conn.Close()
				return nil, fmt.Errorf("upstream CREATE_REPLICATION_SLOT returned incomplete row")
			}
			cp, err := parseLSNText(*values[1])
			if err != nil {
				conn.Close()
				return nil, err
			}
			lease := &SlotLease{conn: conn, SlotName: *values[0], ConsistentPoint: cp, SystemInfo: info}
			if values[2] != nil {
				lease.SnapshotName = *values[2]
			}
			if values[3] != nil {
				lease.OutputPlugin = *values[3]
			}
			if !strings.EqualFold(lease.OutputPlugin, "pgoutput") {
				conn.Close()
				return nil, fmt.Errorf("upstream plugin=%q want pgoutput", lease.OutputPlugin)
			}
			if !opt.ExportSnapshot {
				// No exported snapshot needs a live creator connection. The slot is
				// persistent, so close immediately.
				_ = lease.Close()
			}
			return lease, nil
		}
	}
}

// IdentifySystem returns the source PostgreSQL cluster identity. pgfirewall
// persists the system identifier and rejects reconnects to a different cluster.
func IdentifySystem(cfg Config) (SystemInfo, error) {
	conn, br, err := connect(cfg)
	if err != nil {
		return SystemInfo{}, err
	}
	defer conn.Close()
	return identifySystemOnConn(conn, br)
}

func identifySystemOnConn(conn net.Conn, br *bufio.Reader) (SystemInfo, error) {
	if err := writeMessage(conn, 'Q', append([]byte("IDENTIFY_SYSTEM"), 0)); err != nil {
		return SystemInfo{}, err
	}
	var values []*string
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			return SystemInfo{}, err
		}
		switch typ {
		case 'D':
			values, err = parseTextDataRow(p)
			if err != nil {
				return SystemInfo{}, err
			}
		case 'E':
			return SystemInfo{}, fmt.Errorf("upstream IDENTIFY_SYSTEM failed: %s", pgErrorMessage(p))
		case 'Z':
			if len(values) < 4 || values[0] == nil || values[1] == nil || values[2] == nil {
				return SystemInfo{}, fmt.Errorf("upstream IDENTIFY_SYSTEM returned incomplete row")
			}
			tli, err := strconv.ParseUint(*values[1], 10, 32)
			if err != nil {
				return SystemInfo{}, fmt.Errorf("invalid upstream timeline %q: %w", *values[1], err)
			}
			pos, err := parseLSNText(*values[2])
			if err != nil {
				return SystemInfo{}, err
			}
			info := SystemInfo{SystemID: *values[0], Timeline: uint32(tli), XLogPos: pos}
			if values[3] != nil {
				info.DBName = *values[3]
			}
			return info, nil
		}
	}
}

func parseTextDataRow(p []byte) ([]*string, error) {
	if len(p) < 2 {
		return nil, fmt.Errorf("short DataRow")
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	off := 2
	out := make([]*string, 0, n)
	for i := 0; i < n; i++ {
		if off+4 > len(p) {
			return nil, io.ErrUnexpectedEOF
		}
		l := int32(binary.BigEndian.Uint32(p[off : off+4]))
		off += 4
		if l < 0 {
			out = append(out, nil)
			continue
		}
		if off+int(l) > len(p) {
			return nil, io.ErrUnexpectedEOF
		}
		v := string(p[off : off+int(l)])
		off += int(l)
		vv := v
		out = append(out, &vv)
	}
	return out, nil
}

func parseLSNText(s string) (uint64, error) {
	var hi, lo uint64
	if _, err := fmt.Sscanf(s, "%X/%X", &hi, &lo); err != nil {
		return 0, fmt.Errorf("invalid LSN %q: %w", s, err)
	}
	if lo > 0xffffffff {
		return 0, fmt.Errorf("invalid LSN low half %q", s)
	}
	return hi<<32 | lo, nil
}

// DropReplicationSlot drops the persistent hidden source slot. It is used by
// the firewall's control plane so DROP_REPLICATION_SLOT does not leak source
// WAL-retention state.
func DropReplicationSlot(cfg Config, slot string) error {
	conn, br, err := connect(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	q := fmt.Sprintf("DROP_REPLICATION_SLOT %s", quoteIdent(slot))
	if err := writeMessage(conn, 'Q', append([]byte(q), 0)); err != nil {
		return err
	}
	for {
		typ, _, err := readMessage(br)
		if err != nil {
			return err
		}
		switch typ {
		case 'E':
			return fmt.Errorf("upstream DROP_REPLICATION_SLOT failed")
		case 'Z':
			return nil
		}
	}
}
