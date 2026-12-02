package config

import "testing"

func TestResolvedRequireClientTLS(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name string
		cfg  Config
		want bool
	}{
		{"explicit true wins", Config{RequireClientTLS: &yes}, true},
		{"explicit false wins even with TLS configured", Config{RequireClientTLS: &no, TLSCertFile: "x.pem"}, false},
		{"derived: TLS configured and insecure not allowed", Config{TLSCertFile: "x.pem"}, true},
		{"derived: TLS configured but insecure explicitly allowed", Config{TLSCertFile: "x.pem", AllowInsecure: true}, false},
		{"derived: no TLS configured", Config{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolvedRequireClientTLS(tc.cfg); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestRedactedReportsEffectiveRequireClientTLS(t *testing.T) {
	// A silently derived security default must be visible in the startup log.
	r := Redacted(Config{TLSCertFile: "x.pem"})
	if r["require_client_tls"] != true {
		t.Fatalf("require_client_tls missing or wrong in redacted config: %v", r["require_client_tls"])
	}
}
