package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"pgfirewall/internal/admin"
	"pgfirewall/internal/archive"
	"pgfirewall/internal/cdcapi"
	cfgpkg "pgfirewall/internal/config"
	"pgfirewall/internal/eventbus"
	"pgfirewall/internal/pgoutput"
	"pgfirewall/internal/pgproto"
	"pgfirewall/internal/relay"
	"pgfirewall/internal/transform"
	"pgfirewall/internal/upstream"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "doctor":
		err = doctor(os.Args[2:])
	case "restore":
		err = restore(os.Args[2:])
	case "selftest":
		err = selftest()
	case "version":
		fmt.Println(version)
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
func usage() {
	fmt.Println("pgfirewall serve [-config pgfirewall.json] | doctor [-config ...] | restore [-config ...] | selftest | version")
}

func load(args []string) (cfgpkg.Config, error) {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	p := fs.String("config", "", "JSON config file")
	if err := fs.Parse(args); err != nil {
		return cfgpkg.Config{}, err
	}
	return cfgpkg.Load(*p)
}

type streamRuntime struct {
	name     string
	cfg      cfgpkg.Config
	store    *relay.Store
	server   *pgproto.Server
	listener net.Listener
	admin    *http.Server
	cdcAPI   *http.Server
	bus      *eventbus.Bus
	stop     chan struct{}
	err      chan error
	once     sync.Once
}

func serve(args []string) error {
	cfg, err := load(args)
	if err != nil {
		return err
	}
	var specs []struct {
		name string
		cfg  cfgpkg.Config
	}
	if len(cfg.Streams) == 0 {
		specs = append(specs, struct {
			name string
			cfg  cfgpkg.Config
		}{"default", cfg})
	} else {
		for _, sc := range cfg.Streams {
			specs = append(specs, struct {
				name string
				cfg  cfgpkg.Config
			}{sc.Name, cfg.ForStream(sc)})
		}
	}
	var runs []*streamRuntime
	for _, spec := range specs {
		r, err := startStream(spec.name, spec.cfg)
		if err != nil {
			for _, x := range runs {
				x.Close()
			}
			return fmt.Errorf("start stream %q: %w", spec.name, err)
		}
		runs = append(runs, r)
	}
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case s := <-sig:
		fmt.Printf("shutdown signal=%s\n", s)
	case e := <-firstRuntimeError(runs):
		if e != nil {
			for _, x := range runs {
				x.Close()
			}
			return e
		}
	}
	for _, r := range runs {
		r.Close()
	}
	return nil
}

func firstRuntimeError(runs []*streamRuntime) <-chan error {
	out := make(chan error, 1)
	for _, r := range runs {
		go func(r *streamRuntime) {
			if e := <-r.err; e != nil {
				select {
				case out <- fmt.Errorf("stream %s: %w", r.name, e):
				default:
				}
			}
		}(r)
	}
	return out
}

func startStream(name string, cfg cfgpkg.Config) (*streamRuntime, error) {
	if cfg.SourceSQLAddr == "" || cfg.SourceReplicationAddr == "" {
		return nil, fmt.Errorf("source_sql_addr/source_replication_addr (or source_addr) are required")
	}
	b, _ := json.Marshal(cfgpkg.Redacted(cfg))
	fmt.Printf("pgfirewall %s stream=%s starting %s\n", version, name, b)
	sourceCfg := upstream.Config{Addr: cfg.SourceSQLAddr, User: cfg.SourceUser, Password: cfg.SourcePassword, Database: cfg.SourceDatabase, TLSMode: cfg.SourceTLSMode, TLSCAFile: cfg.SourceTLSCAFile, TLSClientCertFile: cfg.SourceTLSClientCertFile, TLSClientKeyFile: cfg.SourceTLSClientKeyFile}
	serverVersion, err := upstream.QueryScalar(sourceCfg, "SHOW server_version")
	if err != nil {
		return nil, fmt.Errorf("read source server_version: %w", err)
	}
	serverVersionNum, err := upstream.QueryScalar(sourceCfg, "SHOW server_version_num")
	if err != nil {
		return nil, fmt.Errorf("read source server_version_num: %w", err)
	}
	st, err := relay.Open(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	cleanup := func(e error) (*streamRuntime, error) { _ = st.Close(); return nil, e }
	st.SetMaxLogBytes(cfg.MaxSpoolBytes)
	st.SetMirrorBatchBytes(cfg.MirrorBatchBytes)
	if m := recoveryMirror(cfg); m != nil {
		st.SetCommitMirror(m, cfg.MirrorRequired)
		if err := st.SeedCommitMirror(); err != nil {
			return cleanup(fmt.Errorf("seed recovery mirror: %w", err))
		}
	}
	var tc *tls.Config
	if cfg.TLSCertFile != "" {
		cert, e := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if e != nil {
			return cleanup(e)
		}
		tc = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return cleanup(err)
	}
	srv := &pgproto.Server{Store: st, DBName: cfg.DBName, SystemID: cfg.SystemID, ServerVersion: serverVersion, ServerVersionNum: serverVersionNum, UpstreamSQLAddr: cfg.SourceSQLAddr, UpstreamReplicationAddr: cfg.SourceReplicationAddr, UpstreamUser: cfg.SourceUser, UpstreamPassword: cfg.SourcePassword, UpstreamDatabase: cfg.SourceDatabase, UpstreamTLSMode: cfg.SourceTLSMode, UpstreamTLSCAFile: cfg.SourceTLSCAFile, UpstreamTLSClientCertFile: cfg.SourceTLSClientCertFile, UpstreamTLSClientKeyFile: cfg.SourceTLSClientKeyFile, TLSConfig: tc, RequireClientTLS: cfgpkg.ResolvedRequireClientTLS(cfg), Users: cfg.ClientUsers, SharedUpstreamSlot: cfg.SharedUpstreamSlot, SharedStartOptions: cfg.SharedStartOptions}
	if err := srv.ResumeBoundUpstream(); err != nil {
		_ = ln.Close()
		srv.Close()
		return cleanup(fmt.Errorf("resume protected stream: %w", err))
	}
	r := &streamRuntime{name: name, cfg: cfg, store: st, server: srv, listener: ln, stop: make(chan struct{}), err: make(chan error, 4)}
	adminSrv := &http.Server{Addr: cfg.AdminListen, Handler: (&admin.Server{Store: st, Token: cfg.AdminToken, Started: time.Now(), Ready: srv.Ready, UpstreamError: srv.UpstreamError, Compact: srv.Compact}).Handler(), ReadHeaderTimeout: 5 * time.Second}
	r.admin = adminSrv
	if cfg.AdminListen != "" {
		go func() {
			var e error
			if cfg.AdminTLSCertFile != "" {
				e = adminSrv.ListenAndServeTLS(cfg.AdminTLSCertFile, cfg.AdminTLSKeyFile)
			} else {
				e = adminSrv.ListenAndServe()
			}
			if e != nil && e != http.ErrServerClosed {
				r.err <- e
			}
		}()
	}
	if cfg.CDCAPIListen != "" {
		bus, be := eventbus.Open(filepath.Join(cfg.DataDir, "eventbus"))
		if be != nil {
			r.Close()
			return nil, be
		}
		r.bus = bus
		pipeline, pe := loadTransformPipeline(cfg.TransformFile)
		if pe != nil {
			r.Close()
			return nil, pe
		}
		go runProjector(r, st, bus, name, pipeline)
		apiSrv := &http.Server{Addr: cfg.CDCAPIListen, Handler: (&cdcapi.Server{Bus: bus, Token: cfg.CDCAPIToken}).Handler(), ReadHeaderTimeout: 5 * time.Second}
		r.cdcAPI = apiSrv
		go func() {
			var e error
			if cfg.CDCAPITLSCertFile != "" {
				e = apiSrv.ListenAndServeTLS(cfg.CDCAPITLSCertFile, cfg.CDCAPITLSKeyFile)
			} else {
				e = apiSrv.ListenAndServe()
			}
			if e != nil && e != http.ErrServerClosed {
				r.err <- e
			}
		}()
	}
	go func() {
		if e := srv.Serve(ln); e != nil {
			r.err <- e
		}
	}()
	fmt.Printf("stream=%s postgres=%s admin=%s cdc_api=%s tls=%t scram=%t\n", name, ln.Addr(), cfg.AdminListen, cfg.CDCAPIListen, tc != nil, len(cfg.ClientUsers) > 0)
	return r, nil
}

func loadTransformPipeline(path string) (transform.Pipeline, error) {
	if path == "" {
		return transform.Pipeline{}, nil
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return transform.Pipeline{}, e
	}
	var p transform.Pipeline
	if e = json.Unmarshal(b, &p); e != nil {
		var rules []transform.Rule
		if e2 := json.Unmarshal(b, &rules); e2 != nil {
			return p, e
		}
		p.Rules = rules
	}
	return p, nil
}

func runProjector(r *streamRuntime, st *relay.Store, b *eventbus.Bus, name string, p transform.Pipeline) {
	var proj *eventbus.Projector
	var binding string
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		_, opts, ok := st.StreamBinding()
		if !ok && r.cfg.SharedStartOptions != "" {
			opts = r.cfg.SharedStartOptions
			ok = true
		}
		if ok && opts != binding {
			o, e := pgoutput.ParseOptions(opts)
			if e != nil {
				r.err <- fmt.Errorf("CDC projector pgoutput options: %w", e)
				return
			}
			np := &eventbus.Projector{Store: st, Bus: b, Stream: name, Options: o, Pipeline: p, StateDir: filepath.Join(r.cfg.DataDir, "eventbus")}
			if e = np.Open(); e != nil {
				r.err <- e
				return
			}
			proj = np
			binding = opts
		}
		if proj != nil {
			if _, e := proj.Pump(512); e != nil {
				r.err <- fmt.Errorf("CDC projector: %w", e)
				return
			}
		}
		select {
		case <-r.stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (r *streamRuntime) Close() {
	r.once.Do(func() {
		close(r.stop)
		if r.listener != nil {
			_ = r.listener.Close()
		}
		if r.server != nil {
			r.server.Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if r.admin != nil {
			_ = r.admin.Shutdown(ctx)
		}
		if r.cdcAPI != nil {
			_ = r.cdcAPI.Shutdown(ctx)
		}
		if r.bus != nil {
			_ = r.bus.Close()
		}
		if r.store != nil {
			_ = r.store.Close()
		}
	})
}

func recoveryMirror(cfg cfgpkg.Config) archive.RecoveryMirror {
	switch cfg.MirrorType {
	case "filesystem":
		return archive.Filesystem{Root: cfg.MirrorPath}
	case "s3":
		return archive.S3{Endpoint: cfg.S3Endpoint, Bucket: cfg.S3Bucket, Prefix: cfg.S3Prefix, Region: cfg.S3Region, AccessKey: cfg.S3AccessKey, SecretKey: cfg.S3SecretKey, SessionToken: cfg.S3SessionToken}
	default:
		return nil
	}
}

func restore(args []string) error {
	cfg, err := load(args)
	if err != nil {
		return err
	}
	m := recoveryMirror(cfg)
	if m == nil {
		return fmt.Errorf("restore requires mirror_type=filesystem or s3")
	}
	if err := relay.RestoreFromArchive(cfg.DataDir, m); err != nil {
		return err
	}
	// Report what actually landed. A restore that silently produces an empty
	// relay from a mirror that claims real history means the manifest is missing
	// or was overwritten, and serving from here would resume at a false
	// position, so it must not be reported as success.
	var restored int64
	if fi, err := os.Stat(filepath.Join(cfg.DataDir, "relay.log")); err == nil {
		restored = fi.Size()
	}
	if b, err := m.Get("manifest.json"); err == nil {
		var man relay.RecoveryManifest
		if err := json.Unmarshal(b, &man); err == nil {
			if man.SourceSafeLSN > 0 && restored == 0 {
				return fmt.Errorf("restore produced an empty relay although the mirror manifest reports source_safe_lsn=%X/%08X: the mirror manifest may have been overwritten by starting serve on an empty data directory; inspect the mirror before serving", man.SourceSafeLSN>>32, uint32(man.SourceSafeLSN))
			}
			fmt.Printf("PASS restored pgfirewall relay into %s (relay.log %d bytes, source_safe_lsn=%X/%08X)\n", cfg.DataDir, restored, man.SourceSafeLSN>>32, uint32(man.SourceSafeLSN))
			return nil
		}
	}
	fmt.Printf("PASS restored pgfirewall relay into %s (relay.log %d bytes)\n", cfg.DataDir, restored)
	return nil
}

func doctor(args []string) error {
	cfg, err := load(args)
	if err != nil {
		return err
	}
	if cfg.SourceSQLAddr == "" || cfg.SourceReplicationAddr == "" {
		return fmt.Errorf("source SQL and replication addresses are not configured")
	}
	base := upstream.Config{User: cfg.SourceUser, Password: cfg.SourcePassword, Database: cfg.SourceDatabase, TLSMode: cfg.SourceTLSMode, TLSCAFile: cfg.SourceTLSCAFile, TLSClientCertFile: cfg.SourceTLSClientCertFile, TLSClientKeyFile: cfg.SourceTLSClientKeyFile}
	sqlCfg := base
	sqlCfg.Addr = cfg.SourceSQLAddr
	replCfg := base
	replCfg.Addr = cfg.SourceReplicationAddr

	c, _, err := upstream.ConnectSQL(sqlCfg)
	if err != nil {
		return fmt.Errorf("source SQL connectivity/auth: %w", err)
	}
	_ = c.Close()
	rc, _, err := upstream.ConnectReplication(replCfg)
	if err != nil {
		return fmt.Errorf("source replication connectivity/auth: %w", err)
	}
	_ = rc.Close()

	versionNum, err := upstream.QueryScalar(sqlCfg, "SHOW server_version_num")
	if err != nil {
		return fmt.Errorf("read server_version_num: %w", err)
	}
	var vn int
	if _, err := fmt.Sscanf(versionNum, "%d", &vn); err != nil || vn < 160000 || vn >= 190000 {
		return fmt.Errorf("unsupported PostgreSQL server_version_num %q: v0.1 supports PostgreSQL 16-18", versionNum)
	}
	walLevel, err := upstream.QueryScalar(sqlCfg, "SHOW wal_level")
	if err != nil {
		return fmt.Errorf("read wal_level: %w", err)
	}
	if walLevel != "logical" {
		return fmt.Errorf("wal_level=%s; pgfirewall requires wal_level=logical", walLevel)
	}
	repl, err := upstream.QueryScalar(sqlCfg, "SELECT (rolsuper OR rolreplication)::text FROM pg_roles WHERE rolname=current_user")
	if err != nil {
		return fmt.Errorf("check replication privilege: %w", err)
	}
	if repl != "true" && repl != "t" && repl != "on" {
		return fmt.Errorf("configured source user lacks SUPERUSER or REPLICATION privilege")
	}
	maxSlots, err := upstream.QueryScalar(sqlCfg, "SHOW max_replication_slots")
	if err != nil {
		return fmt.Errorf("read max_replication_slots: %w", err)
	}
	var ms int
	if _, err := fmt.Sscanf(maxSlots, "%d", &ms); err != nil || ms < 1 {
		return fmt.Errorf("max_replication_slots=%q; at least one slot is required", maxSlots)
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(cfg.DataDir, ".doctor-")
	if err != nil {
		return fmt.Errorf("data dir not writable: %w", err)
	}
	name := f.Name()
	if _, err := f.Write([]byte("durability-check")); err == nil {
		err = f.Sync()
	}
	_ = f.Close()
	_ = os.Remove(name)
	if err != nil {
		return fmt.Errorf("data fsync failed: %w", err)
	}
	if m := recoveryMirror(cfg); m != nil {
		// Probe the mirror root, not a subdirectory: the manifest is written to
		// the root, and a subdirectory this process creates is one it also owns,
		// which hides exactly the ownership/permission problems that break serve.
		key := fmt.Sprintf("doctor-probe-%d", time.Now().UnixNano())
		if err := m.Put(key, []byte("pgfirewall-doctor")); err != nil {
			if cfg.MirrorRequired {
				return fmt.Errorf("required recovery mirror write: %w", err)
			}
			fmt.Printf("WARN optional recovery mirror write failed: %v\n", err)
		} else {
			fmt.Println("PASS recovery mirror write")
		}
	}
	fmt.Printf("PASS PostgreSQL %s supported\n", versionNum)
	fmt.Println("PASS wal_level=logical")
	fmt.Println("PASS source SQL + replication TLS/auth connectivity")
	fmt.Println("PASS source user has replication privilege")
	fmt.Printf("PASS max_replication_slots=%d\n", ms)
	fmt.Println("PASS local durable data directory fsync")
	fmt.Println("READY pgfirewall preflight passed")
	return nil
}

func selftest() error {
	dir, err := os.MkdirTemp("", "pgfirewall-selftest-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	s, err := relay.Open(dir)
	if err != nil {
		return err
	}
	if err = s.CreateSlot("fast", 0); err != nil {
		return err
	}
	if err = s.CreateSlot("slow", 0); err != nil {
		return err
	}
	var last uint64
	const n = 1200
	blob := bytes.Repeat([]byte("x"), 4096)
	started := time.Now()
	for i := 0; i < n; i++ {
		start := last
		last += uint64(len(blob) + 128)
		payload := relay.DemoPGOutputTxn(uint32(i+1), last-32, last, fmt.Sprint(i), string(blob))
		if err = s.Append(relay.Record{LSN: start, EndLSN: last, Payload: payload}); err != nil {
			return err
		}
	}
	if err = s.Ack("fast", last); err != nil {
		return err
	}
	if err = s.Close(); err != nil {
		return err
	}
	s, err = relay.Open(dir)
	if err != nil {
		return err
	}
	defer s.Close()
	recs, err := s.Read("slow", n+1)
	if err != nil {
		return err
	}
	if len(recs) != n {
		return fmt.Errorf("restart replay got %d want %d", len(recs), n)
	}
	if err = s.Ack("slow", last); err != nil {
		return err
	}
	st, _ := os.Stat(filepath.Join(dir, "relay.log"))
	fmt.Println("PASS pgfirewall durability/replay selftest")
	fmt.Printf("  frames=%d safe_lsn=%s log=%.2fMiB elapsed=%s\n", n, pgproto.FormatLSN(s.SourceSafeLSN()), float64(st.Size())/(1024*1024), time.Since(started).Round(time.Millisecond))
	fmt.Println("  timing is diagnostic, not a benchmark")
	return nil
}
