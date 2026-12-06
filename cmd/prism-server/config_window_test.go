package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gloridust/prism/pkg/prism"
)

func TestLoadConfigStreamWindow(t *testing.T) {
	kp, _ := prism.GenerateServerKeypair()
	psk, _ := prism.NewPSK()
	id, _ := prism.NewClientID()
	for kb, wantErr := range map[int]bool{0: false, 512: false, 8192: false, 100: true, 1 << 20: true} {
		b, _ := json.Marshal(map[string]any{
			"listen":           ":0",
			"self_signed":      "localhost",
			"private_key":      prism.EncodeKey(kp.Private.Bytes()),
			"credentials":      []map[string]any{{"name": "t", "id": prism.EncodeKey(id[:]), "psk": prism.EncodeKey(psk)}},
			"stream_window_kb": kb,
		})
		p := filepath.Join(t.TempDir(), "server.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, _, err := loadConfig(p)
		if wantErr != (err != nil) || (err != nil && !strings.Contains(err.Error(), "stream_window_kb")) {
			t.Errorf("stream_window_kb %d: err = %v, want error %v", kb, err, wantErr)
		}
	}
}
