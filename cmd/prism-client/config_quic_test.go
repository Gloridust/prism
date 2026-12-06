package main

import (
	"strings"
	"testing"
)

func TestValidateQUICCongestion(t *testing.T) {
	base := func() ClientConfig {
		c := ClientConfig{Server: "example.com:8443", SNI: "example.com", Mode: "router", Transport: "quic"}
		c.defaults()
		return c
	}
	for _, tc := range []struct {
		name    string
		mut     func(*ClientConfig)
		wantErr string
	}{
		{"default cubic", func(c *ClientConfig) {}, ""},
		{"explicit cubic", func(c *ClientConfig) { c.QUICCongestion = "cubic" }, ""},
		{"brutal ok", func(c *ClientConfig) { c.QUICCongestion, c.QUICUpMbps, c.QUICDownMbps = "brutal", 10, 25 }, ""},
		{"brutal without rates", func(c *ClientConfig) { c.QUICCongestion = "brutal" }, "quic_up_mbps"},
		{"brutal without down", func(c *ClientConfig) { c.QUICCongestion, c.QUICUpMbps = "brutal", 10 }, "quic_down_mbps"},
		{"brutal on tls", func(c *ClientConfig) {
			c.Transport, c.QUICCongestion, c.QUICUpMbps, c.QUICDownMbps = "", "brutal", 10, 25
		}, "transport \"quic\""},
		{"unknown", func(c *ClientConfig) { c.QUICCongestion = "bbr" }, "unknown value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mut(&c)
			err := c.validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestH3OptionsOnlyForBrutal(t *testing.T) {
	c := &ClientConfig{QUICUpMbps: 10, QUICDownMbps: 25}
	if o := h3Options(c); o.UpMbps != 0 || o.DownMbps != 0 {
		t.Fatalf("cubic config produced brutal options %+v", o)
	}
	c.QUICCongestion = "brutal"
	if o := h3Options(c); o.UpMbps != 10 || o.DownMbps != 25 {
		t.Fatalf("brutal options = %+v, want up 10 down 25", o)
	}
}
