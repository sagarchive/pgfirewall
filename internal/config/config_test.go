package config

import "testing"

func TestDefaultsBindLoopback(t *testing.T) {
	c := Defaults()
	if c.Listen != "127.0.0.1:5432" {
		t.Fatalf("listen=%q", c.Listen)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsUnauthenticatedNonLoopbackPostgres(t *testing.T) {
	c := Defaults()
	c.Listen = "0.0.0.0:5432"
	if err := c.Validate(); err == nil {
		t.Fatal("expected insecure postgres listener rejection")
	}
	c.ClientUsers = map[string]string{"dbz": "secret"}
	if err := c.Validate(); err == nil {
		t.Fatal("expected plaintext non-loopback rejection")
	}
	c.AllowInsecure = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsUnauthenticatedNonLoopbackAdmin(t *testing.T) {
	c := Defaults()
	c.AdminListen = "0.0.0.0:9090"
	if err := c.Validate(); err == nil {
		t.Fatal("expected insecure admin listener rejection")
	}
	c.AdminToken = "secret"
	c.AdminTLSCertFile, c.AdminTLSKeyFile = "admin-cert.pem", "admin-key.pem"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSecureNonLoopbackAccepted(t *testing.T) {
	c := Defaults()
	c.Listen = "0.0.0.0:5432"
	c.AdminListen = "0.0.0.0:9090"
	c.ClientUsers = map[string]string{"dbz": "secret"}
	c.TLSCertFile, c.TLSKeyFile = "cert.pem", "key.pem"
	c.AdminToken = "secret"
	c.AdminTLSCertFile, c.AdminTLSKeyFile = "admin-cert.pem", "admin-key.pem"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
