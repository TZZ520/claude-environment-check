package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeReportRead(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		data    string
		allowed bool
	}{{"旧报告.JSON", `{"schema_version":"1.0.0"}`, true}, {"分享.html", "<!doctype html><title>测试</title>", true}, {"invalid.exe", "{}", false}, {"large.json", strings.Repeat(" ", maxShareBytes+1), false}, {"empty.json", "", false}} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readShareFile(path)
		if (err == nil) != tc.allowed || tc.allowed && got != tc.data {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}
