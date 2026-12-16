package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestInit(t *testing.T) {
	// Test default level
	if err := Init("invalid", "", ""); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if got := current.Load().level; got != WarnLevel {
		t.Errorf("expected default level WarnLevel, got %v", got)
	}

	// Test explicit levels
	levels := map[string]Level{
		"debug":   DebugLevel,
		"info":    InfoLevel,
		"warning": WarnLevel,
		"error":   ErrorLevel,
	}

	for name, want := range levels {
		if err := Init(name, "", ""); err != nil {
			t.Errorf("Init(%s) failed: %v", name, err)
		}
		if got := current.Load().level; got != want {
			t.Errorf("Init(%s): expected level %v, got %v", name, want, got)
		}
	}
}

func TestFileLogging(t *testing.T) {
	tmpDir := t.TempDir()
	accessPath := filepath.Join(tmpDir, "access.log")
	errorPath := filepath.Join(tmpDir, "error.log")

	// Init with files and Debug level
	if err := Init("debug", accessPath, errorPath); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Write logs
	Debug("debug msg")
	Info("info msg")
	Warn("warn msg")
	Error("error msg")
	Access("access msg")

	// Check Error Log content
	content, err := os.ReadFile(errorPath)
	if err != nil {
		t.Fatalf("failed to read error log: %v", err)
	}
	s := string(content)

	if !strings.Contains(s, "[DEBUG] debug msg") {
		t.Error("error log missing debug msg")
	}
	if !strings.Contains(s, "[INFO] info msg") {
		t.Error("error log missing info msg")
	}
	if !strings.Contains(s, "[WARN] warn msg") {
		t.Error("error log missing warn msg")
	}
	if !strings.Contains(s, "[ERR] error msg") {
		t.Error("error log missing error msg")
	}

	// Check Access Log content
	content, err = os.ReadFile(accessPath)
	if err != nil {
		t.Fatalf("failed to read access log: %v", err)
	}
	s = string(content)
	if !strings.Contains(s, "access msg") {
		t.Error("access log missing access msg")
	}
}

func TestSanitizeLogField(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", ""},
		{"/api/v1/users", "/api/v1/users"},                   // clean ASCII fast path
		{"/path\nINJECTED", "/path\\nINJECTED"},              // LF → \n literal
		{"/path\rINJECTED", "/path\\rINJECTED"},              // CR → \r literal
		{"/path\tINJECTED", "/path\\tINJECTED"},              // TAB → \t literal
		{"/path\r\nGET /secret", "/path\\r\\nGET /secret"},   // CRLF attack
		{"/path\x00\x01\x02", "/path???"},                    // other controls → ?
		{"/path\x7f", "/path?"},                              // DEL → ?
		{"normal text with space", "normal text with space"}, // space preserved
		{"unicode ☃ éclair", "unicode ☃ éclair"},             // multibyte UTF-8 preserved
		{"/a\u0085b", "/a?b"},                                // NEL (C1) → ?
		{"/a\u009b2Jb", "/a?2Jb"},                            // CSI (C1) → ?
		{"/a\u2028b\u2029c", "/a?b?c"},                       // line and paragraph separators → ?
		{"/a\x9b[2Jb", "/a?[2Jb"},                            // a bare C1 byte → ?
		{"Āġ 中文 😀 \xff", "Āġ 中文 😀 \xff"},                     // continuation bytes 0x80-0x9F inside whole characters, and a non-UTF-8 byte, kept
	}
	for _, c := range cases {
		got := SanitizeLogField(c.in)
		if got != c.want {
			t.Errorf("SanitizeLogField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestAccessHTTP_LogInjection writes an access log with CRLF-laced user input
// and verifies the output is a single line, not a forged second log entry.
func TestAccessHTTP_LogInjection(t *testing.T) {
	tmpDir := t.TempDir()
	accessPath := filepath.Join(tmpDir, "access.log")
	if err := Init("debug", accessPath, ""); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// Attacker-controlled path, Host header AND User-Agent all try to inject a
	// fake log entry — all must be sanitized.
	evilPath := "/legit\n10.0.0.1 - \"GET /admin HTTP/1.1\" 200 0 0.000ms -> backend"
	evilHost := "victim.example\nINJECTED"
	evilUA := "sqlmap/1.5\nINJECTED-VIA-UA"
	evilRID := "abcdef\nINJECTED-VIA-RID"
	AccessHTTP("1.2.3.4", evilHost, "GET", evilPath, "HTTP/1.1", 200, 0, 0.1, "upstream:80", evilUA, "cross-site\nINJECTED", "image", true, evilRID, "test-site")

	content, err := os.ReadFile(accessPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// After sanitization the literal newline must have been replaced with \n.
	// The log write itself ends with one newline — so we expect exactly one
	// newline at the very end and none in the middle of the user field.
	s := strings.TrimRight(string(content), "\n")
	if strings.Contains(s, "\n") {
		t.Errorf("access log contains embedded newline (injection succeeded): %q", s)
	}
	if !strings.Contains(s, "\\n10.0.0.1") {
		t.Errorf("expected escaped '\\n10.0.0.1' in sanitized output, got: %q", s)
	}
}

// TestAccessHTTP_UAClipped verifies the attacker-controlled User-Agent is length-bounded
// (so a multi-KB UA can't blow up the log line and risk shipper truncation) and the clip
// is rune-safe (never splits a UTF-8 sequence).
func TestAccessHTTP_UAClipped(t *testing.T) {
	// Multi-byte runes (é = 2 bytes) so a naive byte-cut could split one.
	hugeUA := strings.Repeat("é", 4000) // 8000 bytes
	got := clipUA(hugeUA)
	if len(got) > maxUALogLen {
		t.Errorf("clipUA len=%d want <= %d", len(got), maxUALogLen)
	}
	if !utf8.ValidString(got) {
		t.Errorf("clipUA produced invalid UTF-8 (split a rune)")
	}
	// A normal-length UA is returned unchanged.
	const normal = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
	if clipUA(normal) != normal {
		t.Errorf("clipUA mutated a normal UA")
	}
}

// TestAccessL4_Format locks the L4 access-line format log parsers rely on:
// "<ip> - l4 <proto>/<port> <status> <in> <out> <durMs>ms".
func TestAccessL4_Format(t *testing.T) {
	tmpDir := t.TempDir()
	accessPath := filepath.Join(tmpDir, "access.log")
	if err := Init("debug", accessPath, ""); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	AccessL4("203.0.113.5", "tcp", 7000, "no_route", 0, 0, 0.4)
	content, err := os.ReadFile(accessPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got := strings.TrimRight(string(content), "\n")
	want := "203.0.113.5 - l4 tcp/7000 no_route 0 0 0.400ms"
	if got != want {
		t.Errorf("AccessL4 line = %q, want %q", got, want)
	}
}

func TestLogLevelFiltering(t *testing.T) {
	tmpDir := t.TempDir()
	errorPath := filepath.Join(tmpDir, "filtered.log")

	// Init with Error Level
	if err := Init("error", "", errorPath); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	Debug("should not appear")
	Info("should not appear")
	Warn("should not appear")
	Error("should appear")

	content, err := os.ReadFile(errorPath)
	if err != nil {
		t.Fatalf("failed to read log: %v", err)
	}
	s := string(content)

	if strings.Contains(s, "should not appear") {
		t.Error("log contained filtered messages")
	}
	if !strings.Contains(s, "should appear") {
		t.Error("log missing error message")
	}
}

// The access log's quoted fields (path, User-Agent) go through
// appendQuotedField a character at a time: a C1 control or a separator
// there is two or three bytes, and goes too; whole characters stay.
func TestAppendQuotedField_UnicodeControls(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/a\u0085b", "/a?b"},
		{"/a\u2028b", "/a?b"},
		{"/a\x9bb", "/a?b"},
		{"/Āġ/😀\"x", `/Āġ/😀\x22x`},
	}
	for _, c := range cases {
		if got := string(appendQuotedField(nil, c.in)); got != c.want {
			t.Errorf("appendQuotedField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestInit_ClosesPreviousLogFiles(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.log")
	e1 := filepath.Join(dir, "e1.log")
	if err := Init("info", a1, e1); err != nil {
		t.Fatal(err)
	}
	prev := current.Load()
	prevAccess := prev.accessFile
	prevErr := prev.errorFile

	// Re-init to stdout/stderr must close the previously opened files.
	if err := Init("info", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := prevAccess.Write([]byte("late\n")); err == nil {
		t.Error("previous access logFile should be closed after Init re-initialization")
	}
	if _, err := prevErr.Write([]byte("late\n")); err == nil {
		t.Error("previous error logFile should be closed after Init re-initialization")
	}
}

func TestAccessHTTP_HostSpacesSanitized(t *testing.T) {
	line := string(AppendAccessHTTPHead(nil, "203.0.113.1", `evil.com "GET /forged HTTP/1.1"`, "GET", "/real", "HTTP/1.1"))
	// CLF head format: `<ip> - <host> "<method> <path> <proto>" `
	// Splitting on spaces before the opening quote must produce exactly 3 tokens: ip, "-", host.
	prefix, _, ok := strings.Cut(line, ` "`)
	if !ok {
		t.Fatalf("missing quoted request in %q", line)
	}
	fields := strings.Split(prefix, " ")
	if len(fields) != 3 {
		t.Fatalf("host with spaces split CLF tokens into %d fields (%q): %q", len(fields), fields, line)
	}
	if strings.ContainsAny(fields[2], " \"") {
		t.Errorf("sanitized host token still contains space or quote: %q", fields[2])
	}
}

func TestAccessHTTP_DropsOversizedPoolBuffer(t *testing.T) {
	dir := t.TempDir()
	accessPath := filepath.Join(dir, "oversized.log")
	if err := Init("info", accessPath, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Init("warning", "", "") })

	hugePath := "/" + strings.Repeat("a", maxPooledLineBufCap+2048)
	AccessHTTP("1.2.3.4", "example.com", "GET", hugePath, "HTTP/1.1", 200, 0, 0.1, "be", "ua", "", "", false, "rid", "site")

	bp := lineBufs.Get().(*[]byte)
	if cap(*bp) > maxPooledLineBufCap {
		t.Errorf("oversized buffer cap=%d was returned to lineBufs pool (max=%d)", cap(*bp), maxPooledLineBufCap)
	}
	lineBufs.Put(bp)
}
