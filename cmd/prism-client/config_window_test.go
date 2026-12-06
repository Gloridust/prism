package main

import (
	"strings"
	"testing"
)

func TestValidateStreamWindow(t *testing.T) {
	for kb, wantErr := range map[int]bool{0: false, 512: false, 4096: false, 16384: false, 256: true, 16385: true, -1: true} {
		c := ClientConfig{Server: "example.com:443", SNI: "example.com", Mode: "router", StreamWindowKB: kb}
		c.defaults()
		err := c.validate()
		if wantErr != (err != nil) {
			t.Errorf("stream_window_kb %d: err = %v, want error %v", kb, err, wantErr)
		}
		if err != nil && !strings.Contains(err.Error(), "stream_window_kb") {
			t.Errorf("stream_window_kb %d: error %q does not name the key", kb, err)
		}
	}
}
