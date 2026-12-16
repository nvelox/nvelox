package scripting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nvelox/core/logging"
)

func init() {
	logging.Init("debug", "", "")
}

func TestLuaPool_GetPut(t *testing.T) {
	pool := NewLuaPool()

	L := pool.Get()
	if L == nil {
		t.Fatal("expected Lua state")
	}
	pool.Put(L)

	L2 := pool.Get()
	if L2 == nil {
		t.Fatal("expected Lua state from pool")
	}
	pool.Put(L2)
}

func TestRunRequestScript_GetSetHeader(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "test.lua")
	os.WriteFile(script, []byte(`
		local val = nvelox.get_header("X-Test")
		nvelox.set_header("X-Result", val .. "-modified")
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Test", "hello")

	ctx := &RequestContext{Request: r}
	err := RunRequestScript(pool, script, ctx)
	if err != nil {
		t.Fatalf("script error: %v", err)
	}

	if r.Header.Get("X-Result") != "hello-modified" {
		t.Errorf("expected X-Result=hello-modified, got %s", r.Header.Get("X-Result"))
	}
}

func TestRunRequestScript_GetPath(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "path.lua")
	os.WriteFile(script, []byte(`
		local path = nvelox.get_path()
		nvelox.set_header("X-Path", path)
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/api/users", nil)

	ctx := &RequestContext{Request: r}
	RunRequestScript(pool, script, ctx)

	if r.Header.Get("X-Path") != "/api/users" {
		t.Errorf("expected /api/users, got %s", r.Header.Get("X-Path"))
	}
}

func TestRunRequestScript_Deny(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "deny.lua")
	os.WriteFile(script, []byte(`
		local ip = nvelox.get_client_ip()
		if ip == "192.168.1.1" then
			nvelox.deny(403, "blocked")
		end
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:1234"

	ctx := &RequestContext{Request: r}
	RunRequestScript(pool, script, ctx)

	if !ctx.Denied {
		t.Error("expected request to be denied")
	}
	if ctx.DenyStatus != 403 {
		t.Errorf("expected 403, got %d", ctx.DenyStatus)
	}
}

func TestRunRequestScript_SetBackend(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "backend.lua")
	os.WriteFile(script, []byte(`
		local host = nvelox.get_host()
		if host == "special.com" then
			nvelox.set_backend("special-pool")
		end
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "special.com"

	ctx := &RequestContext{Request: r}
	RunRequestScript(pool, script, ctx)

	if ctx.BackendOverride != "special-pool" {
		t.Errorf("expected special-pool, got %s", ctx.BackendOverride)
	}
}

func TestRunRequestScript_Log(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "log.lua")
	os.WriteFile(script, []byte(`
		nvelox.log("test message from lua")
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)

	ctx := &RequestContext{Request: r}
	err := RunRequestScript(pool, script, ctx)
	if err != nil {
		t.Fatalf("script error: %v", err)
	}
	// Test passes if no panic (log message goes to stderr)
}

func TestRunRequestScript_SetPath(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "rewrite.lua")
	os.WriteFile(script, []byte(`
		nvelox.set_path("/rewritten")
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/original", nil)

	ctx := &RequestContext{Request: r}
	RunRequestScript(pool, script, ctx)

	if r.URL.Path != "/rewritten" {
		t.Errorf("expected /rewritten, got %s", r.URL.Path)
	}
}

func TestRunRequestScript_InvalidScript(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "bad.lua")
	os.WriteFile(script, []byte(`this is not valid lua!!!`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)

	ctx := &RequestContext{Request: r}
	err := RunRequestScript(pool, script, ctx)
	if err == nil {
		t.Error("expected error for invalid Lua script")
	}
}

func TestLoadScript_Valid(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "valid.lua")
	os.WriteFile(script, []byte(`local x = 1 + 1`), 0644)

	pool := NewLuaPool()
	err := pool.LoadScript(script)
	if err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
}

func TestLoadScript_Invalid(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "bad.lua")
	os.WriteFile(script, []byte(`function(`), 0644)

	pool := NewLuaPool()
	err := pool.LoadScript(script)
	if err == nil {
		t.Error("expected error for invalid script")
	}
}

// TestStringRepCap verifies that string.rep is bounded and a script
// attempting to allocate a gigabyte via a single call fails fast rather
// than OOMing the process.
func TestStringRepCap(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "rep_bomb.lua")
	// 1 million bytes × 10000 = 10 GB — must be rejected.
	os.WriteFile(script, []byte(`
		local s = string.rep("A", 1000000)
		local big = string.rep(s, 10000)
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	ctx := &RequestContext{Request: r}

	err := RunRequestScript(pool, script, ctx)
	if err == nil {
		t.Fatal("expected error for string.rep memory bomb, got nil")
	}
}

// TestStringRepSmall verifies the cap doesn't break legitimate use.
func TestStringRepSmall(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "rep_ok.lua")
	os.WriteFile(script, []byte(`
		local s = string.rep("x", 100)
		nvelox.set_header("X-Len", tostring(#s))
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	ctx := &RequestContext{Request: r}

	if err := RunRequestScript(pool, script, ctx); err != nil {
		t.Fatalf("legitimate string.rep failed: %v", err)
	}
	if r.Header.Get("X-Len") != "100" {
		t.Errorf("expected X-Len=100, got %q", r.Header.Get("X-Len"))
	}
}

// TestStringRepCap_WithSeparator exercises the sep variant of string.rep
// and the additional length contribution from the separator.
func TestStringRepCap_WithSeparator(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "rep_sep.lua")
	os.WriteFile(script, []byte(`
		local s = string.rep("abc", 10, "---")
		nvelox.set_header("X-Out", s)
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	ctx := &RequestContext{Request: r}
	if err := RunRequestScript(pool, script, ctx); err != nil {
		t.Fatalf("sep variant failed: %v", err)
	}
	expected := "abc---abc---abc---abc---abc---abc---abc---abc---abc---abc"
	if r.Header.Get("X-Out") != expected {
		t.Errorf("unexpected output: %q", r.Header.Get("X-Out"))
	}
}

func TestSandbox_DangerousGlobalsStripped(t *testing.T) {
	tmpDir := t.TempDir()
	script := filepath.Join(tmpDir, "check_globals.lua")
	os.WriteFile(script, []byte(`
		local forbidden = {
			"loadstring", "collectgarbage", "getmetatable", "setmetatable",
			"getfenv", "setfenv", "newproxy", "print", "_printregs",
			"module", "require", "dofile", "loadfile", "load",
			"rawget", "rawset", "rawequal", "os", "io", "debug", "package", "coroutine"
		}
		for _, name in ipairs(forbidden) do
			if _G[name] ~= nil then
				error("forbidden global present: " .. name)
			end
		end
		if string.dump ~= nil then
			error("string.dump must be removed")
		end
		-- Verify safe stdlib functions still work.
		assert(type(string.upper("ok")) == "string")
		assert(math.abs(-5) == 5)
		local tbl = {"a", "b"}
		assert(table.concat(tbl, "-") == "a-b")
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/", nil)
	if err := RunRequestScript(pool, script, &RequestContext{Request: r}); err != nil {
		t.Fatalf("sandbox check failed: %v", err)
	}
}

func TestStringRep_OverflowAndEmptyFastPath(t *testing.T) {
	tmpDir := t.TempDir()
	pool := NewLuaPool()

	// Huge multiplier that would wrap int64 if multiplied directly.
	overflow := filepath.Join(tmpDir, "overflow.lua")
	os.WriteFile(overflow, []byte(`local x = string.rep("AB", 4611686018427387904)`), 0644)
	if err := RunRequestScript(pool, overflow, &RequestContext{Request: httptest.NewRequest("GET", "/", nil)}); err == nil {
		t.Error("expected error for int64-overflow string.rep")
	}

	hugeSep := filepath.Join(tmpDir, "sep_overflow.lua")
	os.WriteFile(hugeSep, []byte(`local x = string.rep("", 10000000, "XXXX")`), 0644)
	if err := RunRequestScript(pool, hugeSep, &RequestContext{Request: httptest.NewRequest("GET", "/", nil)}); err == nil {
		t.Error("expected error for separator overflow string.rep")
	}

	// Empty string + empty separator with huge n must return "" immediately without spinning.
	emptyFast := filepath.Join(tmpDir, "empty_fast.lua")
	os.WriteFile(emptyFast, []byte(`
		local x = string.rep("", 1e15)
		nvelox.set_header("X-Empty", tostring(#x))
	`), 0644)
	r := httptest.NewRequest("GET", "/", nil)
	if err := RunRequestScript(pool, emptyFast, &RequestContext{Request: r}); err != nil {
		t.Fatalf("empty string.rep failed: %v", err)
	}
	if r.Header.Get("X-Empty") != "0" {
		t.Errorf("expected X-Empty=0, got %q", r.Header.Get("X-Empty"))
	}
}

func TestSandbox_NoCrossRequestStateLeakageAndBytecodeCached(t *testing.T) {
	tmpDir := t.TempDir()
	pool := NewLuaPool()

	dirty := filepath.Join(tmpDir, "dirty.lua")
	os.WriteFile(dirty, []byte(`
		leaked_global = "secret-from-req-1"
		string.upper = nil
		error("boom")
	`), 0644)
	if err := RunRequestScript(pool, dirty, &RequestContext{Request: httptest.NewRequest("GET", "/", nil)}); err == nil {
		t.Fatal("expected error from dirty script")
	}

	clean := filepath.Join(tmpDir, "clean.lua")
	os.WriteFile(clean, []byte(`
		assert(leaked_global == nil, "global leaked across requests!")
		assert(string.upper("ok") == "OK", "string.upper mutation leaked!")
		nvelox.set_header("X-Clean", "yes")
	`), 0644)
	if err := pool.LoadScript(clean); err != nil {
		t.Fatalf("LoadScript: %v", err)
	}
	// Remove source file from disk to prove execution uses cached FunctionProto.
	if err := os.Remove(clean); err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("GET", "/", nil)
	if err := RunRequestScript(pool, clean, &RequestContext{Request: r}); err != nil {
		t.Fatalf("cached script failed: %v", err)
	}
	if r.Header.Get("X-Clean") != "yes" {
		t.Errorf("expected X-Clean=yes, got %q", r.Header.Get("X-Clean"))
	}
}

func TestRunRequestScript_SetPathClearsRawPathAndLogSanitized(t *testing.T) {
	tmpDir := t.TempDir()
	errLog := filepath.Join(tmpDir, "err.log")
	if err := logging.Init("info", "", errLog); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logging.Init("debug", "", "") })

	script := filepath.Join(tmpDir, "path_log.lua")
	os.WriteFile(script, []byte(`
		nvelox.set_path("/clean")
		nvelox.log("line1\nFORGED")
	`), 0644)

	pool := NewLuaPool()
	r := httptest.NewRequest("GET", "/orig%2Fencoded", nil)
	r.URL.RawPath = "/orig%2Fencoded"
	if err := RunRequestScript(pool, script, &RequestContext{Request: r}); err != nil {
		t.Fatalf("script error: %v", err)
	}
	if r.URL.Path != "/clean" || r.URL.RawPath != "" {
		t.Errorf("expected Path=/clean and RawPath=\"\", got Path=%q RawPath=%q", r.URL.Path, r.URL.RawPath)
	}

	data, err := os.ReadFile(errLog)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if strings.Contains(content, "\nFORGED") {
		t.Errorf("nvelox.log allowed newline injection: %q", content)
	}
	if !strings.Contains(content, `line1\nFORGED`) {
		t.Errorf("expected escaped newline in log output: %q", content)
	}
}
