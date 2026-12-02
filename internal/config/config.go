package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

type StreamConfig struct {
	Name                    string            `json:"name"`
	Listen                  string            `json:"listen"`
	AdminListen             string            `json:"admin_listen"`
	DataDir                 string            `json:"data_dir"`
	MaxSpoolBytes           int64             `json:"max_spool_bytes"`
	SourceAddr              string            `json:"source_addr"`
	SourceSQLAddr           string            `json:"source_sql_addr"`
	SourceReplicationAddr   string            `json:"source_replication_addr"`
	SourceUser              string            `json:"source_user"`
	SourcePassword          string            `json:"source_password"`
	SourceDatabase          string            `json:"source_database"`
	SourceTLSMode           string            `json:"source_tls_mode"`
	SourceTLSCAFile         string            `json:"source_tls_ca_file"`
	SourceTLSClientCertFile string            `json:"source_tls_client_cert_file"`
	SourceTLSClientKeyFile  string            `json:"source_tls_client_key_file"`
	TLSCertFile             string            `json:"tls_cert_file"`
	TLSKeyFile              string            `json:"tls_key_file"`
	ClientUsers             map[string]string `json:"client_users"`
	DBName                  string            `json:"db_name"`
	SystemID                string            `json:"system_id"`
	MirrorType              string            `json:"mirror_type"`
	MirrorRequired          bool              `json:"mirror_required"`
	MirrorBatchBytes        int64             `json:"mirror_batch_bytes"`
	MirrorPath              string            `json:"mirror_path"`
	S3Endpoint              string            `json:"s3_endpoint"`
	S3Bucket                string            `json:"s3_bucket"`
	S3Prefix                string            `json:"s3_prefix"`
	S3Region                string            `json:"s3_region"`
	S3AccessKey             string            `json:"s3_access_key"`
	S3SecretKey             string            `json:"s3_secret_key"`
	S3SessionToken          string            `json:"s3_session_token"`
	CDCAPIListen            string            `json:"cdc_api_listen"`
	CDCAPIToken             string            `json:"cdc_api_token"`
	CDCAPITLSCertFile       string            `json:"cdc_api_tls_cert_file"`
	CDCAPITLSKeyFile        string            `json:"cdc_api_tls_key_file"`
	TransformFile           string            `json:"transform_file"`
	SharedUpstreamSlot      string            `json:"shared_upstream_slot"`
	SharedStartOptions      string            `json:"shared_start_options"`
}

type Config struct {
	Listen           string `json:"listen"`
	AdminListen      string `json:"admin_listen"`
	DataDir          string `json:"data_dir"`
	MaxSpoolBytes    int64  `json:"max_spool_bytes"`
	AdminToken       string `json:"admin_token"`
	AdminTLSCertFile string `json:"admin_tls_cert_file"`
	AdminTLSKeyFile  string `json:"admin_tls_key_file"`
	AllowInsecure    bool   `json:"allow_insecure"`
	// RequireClientTLS rejects downstream connections that did not negotiate
	// TLS. Nil means "derive": required when downstream TLS is configured and
	// insecure operation was not explicitly allowed. Use ResolvedRequireClientTLS.
	RequireClientTLS *bool `json:"require_client_tls"`

	MirrorType       string `json:"mirror_type"`
	MirrorRequired   bool   `json:"mirror_required"`
	MirrorBatchBytes int64  `json:"mirror_batch_bytes"`
	MirrorPath       string `json:"mirror_path"`
	S3Endpoint       string `json:"s3_endpoint"`
	S3Bucket         string `json:"s3_bucket"`
	S3Prefix         string `json:"s3_prefix"`
	S3Region         string `json:"s3_region"`
	S3AccessKey      string `json:"s3_access_key"`
	S3SecretKey      string `json:"s3_secret_key"`
	S3SessionToken   string `json:"s3_session_token"`

	SourceAddr              string `json:"source_addr"`
	SourceSQLAddr           string `json:"source_sql_addr"`
	SourceReplicationAddr   string `json:"source_replication_addr"`
	SourceUser              string `json:"source_user"`
	SourcePassword          string `json:"source_password"`
	SourceDatabase          string `json:"source_database"`
	SourceTLSMode           string `json:"source_tls_mode"`
	SourceTLSCAFile         string `json:"source_tls_ca_file"`
	SourceTLSClientCertFile string `json:"source_tls_client_cert_file"`
	SourceTLSClientKeyFile  string `json:"source_tls_client_key_file"`

	TLSCertFile string            `json:"tls_cert_file"`
	TLSKeyFile  string            `json:"tls_key_file"`
	ClientUsers map[string]string `json:"client_users"`

	DBName   string `json:"db_name"`
	SystemID string `json:"system_id"`

	CDCAPIListen       string         `json:"cdc_api_listen"`
	CDCAPIToken        string         `json:"cdc_api_token"`
	CDCAPITLSCertFile  string         `json:"cdc_api_tls_cert_file"`
	CDCAPITLSKeyFile   string         `json:"cdc_api_tls_key_file"`
	TransformFile      string         `json:"transform_file"`
	SharedUpstreamSlot string         `json:"shared_upstream_slot"`
	SharedStartOptions string         `json:"shared_start_options"`
	Streams            []StreamConfig `json:"streams,omitempty"`
}

func Defaults() Config {
	return Config{Listen: "127.0.0.1:5432", AdminListen: "127.0.0.1:9090", DataDir: "./data", MaxSpoolBytes: 100 << 30, MirrorBatchBytes: 8 << 20, SourceUser: "postgres", SourceDatabase: "postgres", SourceTLSMode: "prefer", DBName: "postgres", ClientUsers: map[string]string{}}
}

func Load(path string) (Config, error) {
	c := Defaults()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return c, err
		}
		if err := json.Unmarshal(b, &c); err != nil {
			return c, fmt.Errorf("config: %w", err)
		}
		if c.ClientUsers == nil {
			c.ClientUsers = map[string]string{}
		}
	}
	env := func(k string, dst *string) {
		if v, ok := os.LookupEnv(k); ok {
			*dst = v
		}
	}
	env("PGFIREWALL_LISTEN", &c.Listen)
	env("PGFIREWALL_ADMIN_LISTEN", &c.AdminListen)
	env("PGFIREWALL_DATA_DIR", &c.DataDir)
	if v := os.Getenv("PGFIREWALL_MAX_SPOOL_BYTES"); v != "" {
		if n, e := strconv.ParseInt(v, 10, 64); e == nil {
			c.MaxSpoolBytes = n
		}
	}
	if v := os.Getenv("PGFIREWALL_MIRROR_BATCH_BYTES"); v != "" {
		if n, e := strconv.ParseInt(v, 10, 64); e == nil {
			c.MirrorBatchBytes = n
		}
	}
	env("PGFIREWALL_ADMIN_TOKEN", &c.AdminToken)
	env("PGFIREWALL_ADMIN_TLS_CERT_FILE", &c.AdminTLSCertFile)
	env("PGFIREWALL_ADMIN_TLS_KEY_FILE", &c.AdminTLSKeyFile)
	if v := os.Getenv("PGFIREWALL_ALLOW_INSECURE"); v != "" {
		if b, e := strconv.ParseBool(v); e == nil {
			c.AllowInsecure = b
		}
	}
	if v := os.Getenv("PGFIREWALL_REQUIRE_CLIENT_TLS"); v != "" {
		if b, e := strconv.ParseBool(v); e == nil {
			c.RequireClientTLS = &b
		}
	}
	env("PGFIREWALL_MIRROR_TYPE", &c.MirrorType)
	env("PGFIREWALL_MIRROR_PATH", &c.MirrorPath)
	env("PGFIREWALL_S3_ENDPOINT", &c.S3Endpoint)
	env("PGFIREWALL_S3_BUCKET", &c.S3Bucket)
	env("PGFIREWALL_S3_PREFIX", &c.S3Prefix)
	env("PGFIREWALL_S3_REGION", &c.S3Region)
	env("PGFIREWALL_S3_ACCESS_KEY", &c.S3AccessKey)
	env("PGFIREWALL_S3_SECRET_KEY", &c.S3SecretKey)
	env("PGFIREWALL_S3_SESSION_TOKEN", &c.S3SessionToken)
	if v := os.Getenv("PGFIREWALL_MIRROR_REQUIRED"); v != "" {
		if b, e := strconv.ParseBool(v); e == nil {
			c.MirrorRequired = b
		}
	}
	env("PGFIREWALL_SOURCE_ADDR", &c.SourceAddr)
	env("PGFIREWALL_SOURCE_SQL_ADDR", &c.SourceSQLAddr)
	env("PGFIREWALL_SOURCE_REPLICATION_ADDR", &c.SourceReplicationAddr)
	env("PGFIREWALL_SOURCE_USER", &c.SourceUser)
	env("PGFIREWALL_SOURCE_PASSWORD", &c.SourcePassword)
	env("PGFIREWALL_SOURCE_DATABASE", &c.SourceDatabase)
	env("PGFIREWALL_SOURCE_TLS_MODE", &c.SourceTLSMode)
	env("PGFIREWALL_SOURCE_TLS_CA_FILE", &c.SourceTLSCAFile)
	env("PGFIREWALL_SOURCE_TLS_CLIENT_CERT_FILE", &c.SourceTLSClientCertFile)
	env("PGFIREWALL_SOURCE_TLS_CLIENT_KEY_FILE", &c.SourceTLSClientKeyFile)
	env("PGFIREWALL_TLS_CERT_FILE", &c.TLSCertFile)
	env("PGFIREWALL_TLS_KEY_FILE", &c.TLSKeyFile)
	env("PGFIREWALL_DB_NAME", &c.DBName)
	env("PGFIREWALL_SYSTEM_ID", &c.SystemID)
	env("PGFIREWALL_CDC_API_LISTEN", &c.CDCAPIListen)
	env("PGFIREWALL_CDC_API_TOKEN", &c.CDCAPIToken)
	env("PGFIREWALL_CDC_API_TLS_CERT_FILE", &c.CDCAPITLSCertFile)
	env("PGFIREWALL_CDC_API_TLS_KEY_FILE", &c.CDCAPITLSKeyFile)
	env("PGFIREWALL_TRANSFORM_FILE", &c.TransformFile)
	env("PGFIREWALL_SHARED_UPSTREAM_SLOT", &c.SharedUpstreamSlot)
	env("PGFIREWALL_SHARED_START_OPTIONS", &c.SharedStartOptions)
	if c.SourceSQLAddr == "" {
		c.SourceSQLAddr = c.SourceAddr
	}
	if c.SourceReplicationAddr == "" {
		c.SourceReplicationAddr = c.SourceAddr
	}
	if u := os.Getenv("PGFIREWALL_CLIENT_USER"); u != "" {
		c.ClientUsers[u] = os.Getenv("PGFIREWALL_CLIENT_PASSWORD")
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.Listen == "" || c.DataDir == "" {
		return fmt.Errorf("listen and data_dir are required")
	}
	if c.MaxSpoolBytes <= 0 {
		return fmt.Errorf("max_spool_bytes must be > 0")
	}
	if c.MirrorBatchBytes < 0 {
		return fmt.Errorf("mirror_batch_bytes must be >= 0")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("both tls_cert_file and tls_key_file are required")
	}
	if (c.AdminTLSCertFile == "") != (c.AdminTLSKeyFile == "") {
		return fmt.Errorf("both admin_tls_cert_file and admin_tls_key_file are required")
	}
	if (c.CDCAPITLSCertFile == "") != (c.CDCAPITLSKeyFile == "") {
		return fmt.Errorf("both cdc_api_tls_cert_file and cdc_api_tls_key_file are required")
	}
	if (c.SourceTLSClientCertFile == "") != (c.SourceTLSClientKeyFile == "") {
		return fmt.Errorf("both source_tls_client_cert_file and source_tls_client_key_file are required")
	}
	switch strings.ToLower(c.MirrorType) {
	case "", "filesystem", "s3":
	default:
		return fmt.Errorf("invalid mirror_type %q", c.MirrorType)
	}
	if c.MirrorType == "filesystem" && c.MirrorPath == "" {
		return fmt.Errorf("mirror_path required for filesystem mirror")
	}
	if c.MirrorType == "s3" && (c.S3Bucket == "" || c.S3Region == "" || c.S3AccessKey == "" || c.S3SecretKey == "") {
		return fmt.Errorf("s3 bucket, region, access key and secret key are required")
	}
	switch strings.ToLower(c.SourceTLSMode) {
	case "", "disable", "prefer", "require", "verify-full":
	default:
		return fmt.Errorf("invalid source_tls_mode %q", c.SourceTLSMode)
	}
	for u, p := range c.ClientUsers {
		if strings.TrimSpace(u) == "" || p == "" {
			return fmt.Errorf("client_users contains empty user/password")
		}
	}
	if !c.AllowInsecure {
		if externallyReachable(c.Listen) {
			if len(c.ClientUsers) == 0 {
				return fmt.Errorf("non-loopback listen %q requires client_users (or explicitly set allow_insecure=true)", c.Listen)
			}
			if c.TLSCertFile == "" {
				return fmt.Errorf("non-loopback listen %q requires downstream TLS (or explicitly set allow_insecure=true)", c.Listen)
			}
		}
		if c.AdminListen != "" && externallyReachable(c.AdminListen) {
			if c.AdminToken == "" {
				return fmt.Errorf("non-loopback admin_listen %q requires admin_token (or explicitly set allow_insecure=true)", c.AdminListen)
			}
			if c.AdminTLSCertFile == "" {
				return fmt.Errorf("non-loopback admin_listen %q requires admin TLS (or explicitly set allow_insecure=true)", c.AdminListen)
			}
		}
	}
	if !c.AllowInsecure && c.CDCAPIListen != "" && externallyReachable(c.CDCAPIListen) {
		if c.CDCAPIToken == "" {
			return fmt.Errorf("non-loopback cdc_api_listen %q requires cdc_api_token (or explicitly set allow_insecure=true)", c.CDCAPIListen)
		}
		if c.CDCAPITLSCertFile == "" {
			return fmt.Errorf("non-loopback cdc_api_listen %q requires CDC API TLS (or explicitly set allow_insecure=true)", c.CDCAPIListen)
		}
	}
	if c.SharedUpstreamSlot != "" && strings.TrimSpace(c.SharedStartOptions) == "" {
		return fmt.Errorf("shared_upstream_slot requires shared_start_options")
	}
	if len(c.Streams) > 0 {
		seenNames, seenListen, seenDirs := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for i, st := range c.Streams {
			if strings.TrimSpace(st.Name) == "" {
				return fmt.Errorf("streams[%d].name is required", i)
			}
			if seenNames[st.Name] {
				return fmt.Errorf("duplicate stream name %q", st.Name)
			}
			seenNames[st.Name] = true
			merged := c.ForStream(st)
			merged.Streams = nil
			if err := merged.Validate(); err != nil {
				return fmt.Errorf("stream %q: %w", st.Name, err)
			}
			if seenListen[merged.Listen] {
				return fmt.Errorf("stream %q duplicates listen %q", st.Name, merged.Listen)
			}
			seenListen[merged.Listen] = true
			if seenDirs[merged.DataDir] {
				return fmt.Errorf("stream %q duplicates data_dir %q", st.Name, merged.DataDir)
			}
			seenDirs[merged.DataDir] = true
		}
	}
	return nil
}

// ForStream overlays a named stream on root defaults. Secrets may be specified
// per-stream; unspecified security/source fields inherit the root configuration.
func (c Config) ForStream(s StreamConfig) Config {
	o := c
	o.Streams = nil
	if s.Listen != "" {
		o.Listen = s.Listen
	}
	if s.AdminListen != "" {
		o.AdminListen = s.AdminListen
	}
	if s.DataDir != "" {
		o.DataDir = s.DataDir
	}
	if s.MaxSpoolBytes > 0 {
		o.MaxSpoolBytes = s.MaxSpoolBytes
	}
	if s.SourceAddr != "" {
		o.SourceAddr = s.SourceAddr
	}
	if s.SourceSQLAddr != "" {
		o.SourceSQLAddr = s.SourceSQLAddr
	}
	if s.SourceReplicationAddr != "" {
		o.SourceReplicationAddr = s.SourceReplicationAddr
	}
	if s.SourceUser != "" {
		o.SourceUser = s.SourceUser
	}
	if s.SourcePassword != "" {
		o.SourcePassword = s.SourcePassword
	}
	if s.SourceDatabase != "" {
		o.SourceDatabase = s.SourceDatabase
	}
	if s.SourceTLSMode != "" {
		o.SourceTLSMode = s.SourceTLSMode
	}
	if s.SourceTLSCAFile != "" {
		o.SourceTLSCAFile = s.SourceTLSCAFile
	}
	if s.SourceTLSClientCertFile != "" {
		o.SourceTLSClientCertFile = s.SourceTLSClientCertFile
	}
	if s.SourceTLSClientKeyFile != "" {
		o.SourceTLSClientKeyFile = s.SourceTLSClientKeyFile
	}
	if s.TLSCertFile != "" {
		o.TLSCertFile = s.TLSCertFile
	}
	if s.TLSKeyFile != "" {
		o.TLSKeyFile = s.TLSKeyFile
	}
	if s.ClientUsers != nil {
		o.ClientUsers = s.ClientUsers
	}
	if s.DBName != "" {
		o.DBName = s.DBName
	}
	if s.SystemID != "" {
		o.SystemID = s.SystemID
	}
	if s.MirrorType != "" {
		o.MirrorType = s.MirrorType
	}
	if s.MirrorPath != "" {
		o.MirrorPath = s.MirrorPath
	}
	if s.MirrorBatchBytes > 0 {
		o.MirrorBatchBytes = s.MirrorBatchBytes
	}
	if s.MirrorRequired {
		o.MirrorRequired = true
	}
	if s.S3Endpoint != "" {
		o.S3Endpoint = s.S3Endpoint
	}
	if s.S3Bucket != "" {
		o.S3Bucket = s.S3Bucket
	}
	if s.S3Prefix != "" {
		o.S3Prefix = s.S3Prefix
	}
	if s.S3Region != "" {
		o.S3Region = s.S3Region
	}
	if s.S3AccessKey != "" {
		o.S3AccessKey = s.S3AccessKey
	}
	if s.S3SecretKey != "" {
		o.S3SecretKey = s.S3SecretKey
	}
	if s.S3SessionToken != "" {
		o.S3SessionToken = s.S3SessionToken
	}
	if s.CDCAPIListen != "" {
		o.CDCAPIListen = s.CDCAPIListen
	}
	if s.CDCAPIToken != "" {
		o.CDCAPIToken = s.CDCAPIToken
	}
	if s.CDCAPITLSCertFile != "" {
		o.CDCAPITLSCertFile = s.CDCAPITLSCertFile
	}
	if s.CDCAPITLSKeyFile != "" {
		o.CDCAPITLSKeyFile = s.CDCAPITLSKeyFile
	}
	if s.TransformFile != "" {
		o.TransformFile = s.TransformFile
	}
	if s.SharedUpstreamSlot != "" {
		o.SharedUpstreamSlot = s.SharedUpstreamSlot
	}
	if s.SharedStartOptions != "" {
		o.SharedStartOptions = s.SharedStartOptions
	}
	if o.SourceSQLAddr == "" {
		o.SourceSQLAddr = o.SourceAddr
	}
	if o.SourceReplicationAddr == "" {
		o.SourceReplicationAddr = o.SourceAddr
	}
	return o
}

// externallyReachable is deliberately conservative. Empty/wildcard/non-IP hosts
// are treated as non-loopback because they may bind beyond the local machine.
func externallyReachable(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return true
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// ResolvedRequireClientTLS reports whether downstream connections must
// negotiate TLS. An explicit setting always wins. Otherwise it is required when
// TLS is configured and insecure operation was not explicitly allowed, because
// an operator who configured TLS and disallowed insecure operation does not
// expect a client to be able to opt back into cleartext.
func ResolvedRequireClientTLS(c Config) bool {
	if c.RequireClientTLS != nil {
		return *c.RequireClientTLS
	}
	return c.TLSCertFile != "" && !c.AllowInsecure
}

func Redacted(c Config) map[string]any {
	return map[string]any{"listen": c.Listen, "admin_listen": c.AdminListen, "data_dir": c.DataDir, "max_spool_bytes": c.MaxSpoolBytes, "mirror_type": c.MirrorType, "mirror_required": c.MirrorRequired, "mirror_batch_bytes": c.MirrorBatchBytes, "source_sql_addr": c.SourceSQLAddr, "source_replication_addr": c.SourceReplicationAddr, "source_user": c.SourceUser, "source_database": c.SourceDatabase, "source_tls_mode": c.SourceTLSMode, "tls_enabled": c.TLSCertFile != "", "require_client_tls": ResolvedRequireClientTLS(c), "client_user_count": len(c.ClientUsers), "admin_auth": c.AdminToken != "", "admin_tls_enabled": c.AdminTLSCertFile != "", "allow_insecure": c.AllowInsecure, "cdc_api_listen": c.CDCAPIListen, "shared_upstream_slot": c.SharedUpstreamSlot, "stream_count": len(c.Streams)}
}

func BoolEnv(k string, def bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	b, _ := strconv.ParseBool(v)
	return b
}
