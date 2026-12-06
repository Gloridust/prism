package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gloridust/prism/pkg/prism"
)

func TestLoadConfigQUICCongestion(t *testing.T) {
	kp, _ := prism.GenerateServerKeypair()
	psk, _ := prism.NewPSK()
	id, _ := prism.NewClientID()
	write := func(extra map[string]any) string {
		cfg := map[string]any{
			"listen":      ":0",
			"self_signed": "localhost",
			"private_key": prism.EncodeKey(kp.Private.Bytes()),
			"credentials": []map[string]any{{"name": "t", "id": prism.EncodeKey(id[:]), "psk": prism.EncodeKey(psk)}},
		}
		for k, v := range extra {
			cfg[k] = v
		}
		b, _ := json.Marshal(cfg)
		p := filepath.Join(t.TempDir(), "server.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name    string
		extra   map[string]any
		wantErr string
	}{
		{"default", nil, ""},
		{"brutal with cap", map[string]any{"quic_congestion": "brutal", "quic_brutal_max_mbps": 100}, ""},
		{"brutal without cap", map[string]any{"quic_congestion": "brutal"}, "quic_brutal_max_mbps"},
		{"unknown", map[string]any{"quic_congestion": "reno"}, "unknown value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := loadConfig(write(tc.extra))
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
