package scripting

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"nvelox/core/logging"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"
)

// Script resource limits.
const (
	MaxScriptDuration     = 5 * time.Second
	MaxStringRepOutput    = 1 << 20  // 1 MiB cap on string.rep output
	MaxScriptMemoryGrowth = 64 << 20 // retained for backward compatibility
	MemoryPollInterval    = 50 * time.Millisecond
)

// safeGlobals is the explicit whitelist of global names exposed inside a
// sandboxed Lua VM. Everything outside this set (including dofile, loadfile,
// load, loadstring, collectgarbage, getmetatable, setmetatable, getfenv,
// setfenv, newproxy, rawget, rawset, rawequal, print, _printregs, module,
// require, os, io, debug, package, coroutine, channel) is stripped from _G.
var safeGlobals = map[string]bool{
	"_G":       true,
	"_VERSION": true,
	"assert":   true,
	"error":    true,
	"ipairs":   true,
	"math":     true,
	"next":     true,
	"pairs":    true,
	"pcall":    true,
	"select":   true,
	"string":   true,
	"table":    true,
	"tonumber": true,
	"tostring": true,
	"type":     true,
	"unpack":   true,
	"xpcall":   true,
}

// LuaPool compiles and caches Lua script bytecode (*lua.FunctionProto) and
// creates fresh sandboxed Lua VMs so scripts can never leak globals, mutated
// stdlib tables, or errored VM state across requests.
type LuaPool struct {
	scripts map[string]*lua.FunctionProto // path -> compiled bytecode
	mu      sync.RWMutex
}

// newSandboxedState constructs a fresh, tightly sandboxed Lua VM containing
// only explicitly whitelisted globals and resource-guarded stdlib functions.
func newSandboxedState() *lua.LState {
	L := lua.NewState(lua.Options{
		SkipOpenLibs:    true,
		CallStackSize:   128,
		RegistrySize:    256,
		RegistryMaxSize: 65536,
	})
	lua.OpenBase(L)
	lua.OpenString(L)
	lua.OpenTable(L)
	lua.OpenMath(L)

	// Explicitly strip every global not on the safe whitelist.
	g := L.G.Global
	var toRemove []lua.LValue
	g.ForEach(func(k, _ lua.LValue) {
		name, ok := k.(lua.LString)
		if !ok || !safeGlobals[string(name)] {
			toRemove = append(toRemove, k)
		}
	})
	for _, k := range toRemove {
		L.SetTable(g, k, lua.LNil)
	}

	installResourceGuards(L)
	return L
}

// NewLuaPool creates a sandboxed Lua execution pool with bytecode caching.
func NewLuaPool() *LuaPool {
	return &LuaPool{
		scripts: make(map[string]*lua.FunctionProto),
	}
}

// installResourceGuards replaces stdlib functions that can amplify small
// inputs into large heap allocations or expose bytecode internals.
func installResourceGuards(L *lua.LState) {
	strTable := L.GetGlobal("string")
	if strTable == lua.LNil {
		return
	}
	// Remove string.dump (can dump bytecode of functions).
	L.SetField(strTable, "dump", lua.LNil)

	// string.rep(s, n [, sep]) — bound total output to MaxStringRepOutput
	// without risking int64 overflow during size calculation.
	L.SetField(strTable, "rep", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		num := L.CheckNumber(2)
		sep := L.OptString(3, "")
		if math.IsNaN(float64(num)) || num <= 0 {
			L.Push(lua.LString(""))
			return 1
		}
		if len(s) == 0 && len(sep) == 0 {
			L.Push(lua.LString(""))
			return 1
		}
		if math.IsInf(float64(num), 0) || num > lua.LNumber(MaxStringRepOutput+1) {
			L.RaiseError("string.rep: output size exceeds %d-byte cap", MaxStringRepOutput)
			return 0
		}
		n := int(num)
		if n <= 0 {
			L.Push(lua.LString(""))
			return 1
		}
		// Guard against int64 overflow BEFORE multiplying.
		if len(s) > 0 && n > MaxStringRepOutput/len(s) {
			L.RaiseError("string.rep: output size exceeds %d-byte cap", MaxStringRepOutput)
			return 0
		}
		if n > 1 && len(sep) > 0 && (n-1) > MaxStringRepOutput/len(sep) {
			L.RaiseError("string.rep: output size exceeds %d-byte cap", MaxStringRepOutput)
			return 0
		}
		total := n * len(s)
		if n > 1 {
			total += (n - 1) * len(sep)
		}
		if total < 0 || total > MaxStringRepOutput {
			L.RaiseError("string.rep: output size %d exceeds %d-byte cap", total, MaxStringRepOutput)
			return 0
		}
		if total == 0 {
			L.Push(lua.LString(""))
			return 1
		}
		buf := make([]byte, 0, total)
		for i := 0; i < n; i++ {
			if i > 0 && sep != "" {
				buf = append(buf, sep...)
			}
			buf = append(buf, s...)
		}
		L.Push(lua.LString(string(buf)))
		return 1
	}))
}

func compileScript(path string) (*lua.FunctionProto, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	chunk, err := parse.Parse(f, path)
	if err != nil {
		return nil, err
	}
	return lua.Compile(chunk, path)
}

func runCompiled(L *lua.LState, proto *lua.FunctionProto) error {
	ctx, cancel := context.WithTimeout(context.Background(), MaxScriptDuration)
	defer cancel()
	L.SetContext(ctx)
	defer L.RemoveContext()

	fn := L.NewFunctionFromProto(proto)
	L.Push(fn)
	return L.PCall(0, lua.MultRet, nil)
}

// LoadScript pre-compiles and caches a Lua script from file.
func (p *LuaPool) LoadScript(path string) error {
	proto, err := compileScript(path)
	if err != nil {
		return fmt.Errorf("lua compile error: %v", err)
	}

	p.mu.Lock()
	p.scripts[path] = proto
	p.mu.Unlock()
	return nil
}

func (p *LuaPool) getOrCompile(path string) (*lua.FunctionProto, error) {
	if p != nil {
		p.mu.RLock()
		proto, ok := p.scripts[path]
		p.mu.RUnlock()
		if ok {
			return proto, nil
		}
	}
	proto, err := compileScript(path)
	if err != nil {
		return nil, err
	}
	if p != nil {
		p.mu.Lock()
		p.scripts[path] = proto
		p.mu.Unlock()
	}
	return proto, nil
}

// Get returns a fresh sandboxed Lua VM.
func (p *LuaPool) Get() *lua.LState {
	return newSandboxedState()
}

// Put closes the Lua VM rather than recycling potentially mutated/errored state.
func (p *LuaPool) Put(L *lua.LState) {
	if L != nil {
		L.Close()
	}
}

// RequestContext holds the request state exposed to Lua scripts.
type RequestContext struct {
	Request         *http.Request
	Writer          http.ResponseWriter
	Denied          bool
	DenyStatus      int
	DenyMessage     string
	BackendOverride string
}

// RunRequestScript executes a cached Lua request script in a fresh sandboxed VM
// with a bounded execution timeout.
func RunRequestScript(pool *LuaPool, scriptPath string, ctx *RequestContext) error {
	proto, err := pool.getOrCompile(scriptPath)
	if err != nil {
		logging.Error("[LUA] Script compile error in %s: %s", logging.SanitizeLogField(scriptPath), logging.SanitizeLogField(err.Error()))
		return err
	}

	L := newSandboxedState()
	defer L.Close()

	// Register the nvelox API module
	registerAPI(L, ctx)

	if err := runCompiled(L, proto); err != nil {
		logging.Error("[LUA] Script error in %s: %s", logging.SanitizeLogField(scriptPath), logging.SanitizeLogField(err.Error()))
		return err
	}
	return nil
}

// RunResponseScript executes a cached Lua response script in a fresh sandboxed VM.
func RunResponseScript(pool *LuaPool, scriptPath string, resp *http.Response, r *http.Request) error {
	proto, err := pool.getOrCompile(scriptPath)
	if err != nil {
		logging.Error("[LUA] Response script compile error in %s: %s", logging.SanitizeLogField(scriptPath), logging.SanitizeLogField(err.Error()))
		return err
	}

	L := newSandboxedState()
	defer L.Close()

	// Register response API
	mod := L.NewTable()

	L.SetField(mod, "get_status", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LNumber(resp.StatusCode))
		return 1
	}))

	L.SetField(mod, "get_header", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		L.Push(lua.LString(resp.Header.Get(name)))
		return 1
	}))

	L.SetField(mod, "set_header", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		value := L.CheckString(2)
		resp.Header.Set(name, value)
		return 0
	}))

	L.SetField(mod, "log", L.NewFunction(func(L *lua.LState) int {
		msg := L.CheckString(1)
		logging.Info("[LUA] %s", logging.SanitizeLogField(msg))
		return 0
	}))

	L.SetGlobal("nvelox", mod)

	if err := runCompiled(L, proto); err != nil {
		logging.Error("[LUA] Response script error in %s: %s", logging.SanitizeLogField(scriptPath), logging.SanitizeLogField(err.Error()))
		return err
	}
	return nil
}

func registerAPI(L *lua.LState, ctx *RequestContext) {
	mod := L.NewTable()

	// nvelox.get_header(name) -> string
	L.SetField(mod, "get_header", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		L.Push(lua.LString(ctx.Request.Header.Get(name)))
		return 1
	}))

	// nvelox.set_header(name, value)
	L.SetField(mod, "set_header", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		value := L.CheckString(2)
		ctx.Request.Header.Set(name, value)
		return 0
	}))

	// nvelox.get_path() -> string
	L.SetField(mod, "get_path", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(ctx.Request.URL.Path))
		return 1
	}))

	// nvelox.set_path(path)
	L.SetField(mod, "set_path", L.NewFunction(func(L *lua.LState) int {
		path := L.CheckString(1)
		ctx.Request.URL.Path = path
		ctx.Request.URL.RawPath = ""
		return 0
	}))

	// nvelox.get_method() -> string
	L.SetField(mod, "get_method", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(ctx.Request.Method))
		return 1
	}))

	// nvelox.get_client_ip() -> string
	L.SetField(mod, "get_client_ip", L.NewFunction(func(L *lua.LState) int {
		host, _, err := net.SplitHostPort(ctx.Request.RemoteAddr)
		if err != nil {
			host = ctx.Request.RemoteAddr
		}
		L.Push(lua.LString(host))
		return 1
	}))

	// nvelox.get_host() -> string
	L.SetField(mod, "get_host", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(ctx.Request.Host))
		return 1
	}))

	// nvelox.get_query(name) -> string
	L.SetField(mod, "get_query", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		L.Push(lua.LString(ctx.Request.URL.Query().Get(name)))
		return 1
	}))

	// nvelox.deny(status, message)
	L.SetField(mod, "deny", L.NewFunction(func(L *lua.LState) int {
		status := L.CheckInt(1)
		msg := L.OptString(2, "Forbidden")
		ctx.Denied = true
		ctx.DenyStatus = status
		ctx.DenyMessage = msg
		return 0
	}))

	// nvelox.set_backend(name)
	L.SetField(mod, "set_backend", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		ctx.BackendOverride = name
		return 0
	}))

	// nvelox.log(message)
	L.SetField(mod, "log", L.NewFunction(func(L *lua.LState) int {
		msg := L.CheckString(1)
		logging.Info("[LUA] %s", logging.SanitizeLogField(msg))
		return 0
	}))

	L.SetGlobal("nvelox", mod)
}
