package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vndroid/xGate/internal/config"
	"github.com/vndroid/xGate/internal/conntrack"
	"github.com/vndroid/xGate/internal/nft"
	"github.com/vndroid/xGate/internal/reconcile"
	"github.com/vndroid/xGate/internal/sockets"
	"github.com/vndroid/xGate/internal/store"
)

type fakeNFT struct {
	mu      sync.Mutex
	last    string
	err     error
	block   chan struct{} // 非 nil 时 Apply 会阻塞，直到它被关闭
	entered chan struct{} // 非 nil 时 Apply 开始执行时会发送一个信号
	linger  time.Duration // Apply 至少执行这么久，期间 ctx 被取消则返回错误
}

func (f *fakeNFT) Apply(ctx context.Context, s string) error {
	if f.entered != nil {
		f.entered <- struct{}{}
	}
	if f.block != nil {
		<-f.block
	}
	if f.linger > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(f.linger):
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = s
	return f.err
}

// fakeKiller 同时实现 conntrack.Killer 和 sockets.Destroyer，按调用顺序记录到 calls。
type fakeKiller struct {
	mu         sync.Mutex
	conns      []conntrack.Conn // 当前的 TCP 连接，删除 conntrack 记录后消失
	udp        []conntrack.Conn
	calls      []string
	listErr    error
	destroyErr error
}

func (k *fakeKiller) flows(proto string) *[]conntrack.Conn {
	if proto == "udp" {
		return &k.udp
	}
	return &k.conns
}

func (k *fakeKiller) List(_ context.Context, f conntrack.Flow) ([]conntrack.Conn, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, fmt.Sprintf("list %s %s %d", f.Src, f.Proto, f.DPort))
	if k.listErr != nil {
		return nil, k.listErr
	}
	var out []conntrack.Conn
	for _, c := range *k.flows(f.Proto) {
		if f.Src.Contains(c.Client) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (k *fakeKiller) Kill(_ context.Context, f conntrack.Flow) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, fmt.Sprintf("conntrack %s %s %d", f.Src, f.Proto, f.DPort))
	flows := k.flows(f.Proto)
	before := len(*flows)
	*flows = slices.DeleteFunc(*flows, func(c conntrack.Conn) bool { return f.Src.Contains(c.Client) })
	return before - len(*flows), nil
}

func (k *fakeKiller) Destroy(_ context.Context, conns []sockets.Conn) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	call := "destroy"
	for _, c := range conns {
		call += " " + c.Peer.String()
	}
	k.calls = append(k.calls, call)
	return len(conns), k.destroyErr
}

// take 返回并清空到目前为止的调用记录。
func (k *fakeKiller) take() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	calls := k.calls
	k.calls = nil
	return calls
}

// flowsFrom 返回来自这些客户端地址的 conntrack 记录。
func flowsFrom(peers ...string) []conntrack.Conn {
	var out []conntrack.Conn
	for _, peer := range peers {
		p := netip.MustParseAddrPort(peer)
		out = append(out, conntrack.Conn{Client: p.Addr(), Socket: sockets.Conn{Local: netip.MustParseAddrPort("10.9.9.9:8080"), Peer: p}})
	}
	return out
}

type env struct {
	srv        *httptest.Server
	srvHandler *Server
	nft        *fakeNFT
	killer     *fakeKiller
	now        time.Time
}

func setup(t *testing.T, token string) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{nft: &fakeNFT{}, killer: &fakeKiller{}, now: time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return e.now }
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fwd := []config.Forward{{Name: "d", ListenPort: 35353, TargetPort: 8080, Protocols: []string{"tcp", "udp"}}}
	rec := reconcile.New(st, e.nft, nft.Ruleset{Table: "xgate", Forwards: fwd}, time.Minute, log)
	rec.Now = clock
	s := &Server{
		Store: st, Rec: rec, Killer: e.killer, Sockets: e.killer, Forwards: fwd,
		MinPrefix: config.MinPrefixLen{IPv4: 8, IPv6: 32}, Token: token, Log: log, Now: clock,
	}
	e.srv, e.srvHandler = httptest.NewServer(s.Handler()), s
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(t *testing.T, method, path, body string, hdr ...string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: decode response: %v", method, path, err)
	}
	return resp.StatusCode, out
}

func (e *env) lastAudit(t *testing.T) map[string]any {
	t.Helper()
	_, out := e.do(t, "GET", "/v1/audit?limit=1", "")
	return out["records"].([]any)[0].(map[string]any)
}

func TestAddListDelete(t *testing.T) {
	e := setup(t, "")
	code, out := e.do(t, "POST", "/v1/allowlist", `{"cidr":"198.51.100.9/24","comment":"office","ttl":"24h"}`, "X-Xgate-Actor", "ops")
	if code != http.StatusCreated {
		t.Fatalf("add: %d %v", code, out)
	}
	entry := out["entry"].(map[string]any)
	if entry["cidr"] != "198.51.100.0/24" || entry["ttl_seconds"].(float64) != 86400 || !strings.HasPrefix(entry["created_by"].(string), "ops@") {
		t.Errorf("unexpected entry: %v", entry)
	}
	if !strings.Contains(e.nft.last, "198.51.100.0/24 timeout 86400s") {
		t.Errorf("kernel not synced:\n%s", e.nft.last)
	}

	if code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"198.51.100.0/24","comment":"office"}`); code != http.StatusOK {
		t.Errorf("re-add should update and return 200, got %d", code)
	}

	code, out = e.do(t, "GET", "/v1/allowlist", "")
	if code != 200 || len(out["entries"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}

	// 未编码和 %2F 编码的路径都应可用。
	if code, out := e.do(t, "DELETE", "/v1/allowlist/198.51.100.0%2F24", ""); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	if code, _ := e.do(t, "DELETE", "/v1/allowlist/198.51.100.0/24", ""); code != http.StatusNotFound {
		t.Errorf("second delete: %d", code)
	}
	if strings.Contains(e.nft.last, "198.51.100.0/24") {
		t.Errorf("deleted prefix still in kernel:\n%s", e.nft.last)
	}

	code, out = e.do(t, "GET", "/v1/audit?limit=10", "")
	if recs := out["records"].([]any); code != 200 || len(recs) != 3 || recs[0].(map[string]any)["action"] != "delete" {
		t.Errorf("audit: %d %v", code, out)
	}
}

func TestAddValidation(t *testing.T) {
	e := setup(t, "")
	cases := []string{
		`{"cidr":"0.0.0.0/0"}`,
		`{"cidr":"10.0.0.0/7"}`,
		`{"cidr":"2001:db8::/16"}`,
		`{"cidr":"bogus"}`,
		`{"cidr":"10.0.0.0/24","ttl":"soon"}`,
		`{"cidr":"10.0.0.0/24","ttl":"0s"}`,
		`{"cidr":"10.0.0.0/24","unknown":1}`,
	}
	for _, body := range cases {
		if code, out := e.do(t, "POST", "/v1/allowlist", body); code != http.StatusBadRequest {
			t.Errorf("%s: got %d %v, want 400", body, code, out)
		}
	}
	if code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"0.0.0.0/0","force":true}`); code != http.StatusCreated {
		t.Errorf("forced /0 rejected: %d", code)
	}
	if code, out := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24","ttl":"7d"}`); code != http.StatusCreated ||
		out["entry"].(map[string]any)["ttl_seconds"].(float64) != 7*86400 {
		t.Errorf("7d ttl: %d %v", code, out)
	}
}

func TestDeleteKillsOnlyUncoveredFlows(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.128/25"}`)
	e.killer.conns = flowsFrom("10.0.0.5:5000", "10.0.0.6:5001", "10.0.0.7:5002", "10.0.0.200:5003")
	e.killer.conns[2].Closed = true
	e.killer.udp = flowsFrom("10.0.0.5:6000", "10.0.0.201:6001")

	code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", "")
	if code != 200 || out["killed_connections"].(float64) != 4 || out["reset_sockets"].(float64) != 2 || out["warnings"] != nil {
		t.Fatalf("delete: %d %v", code, out)
	}
	// 先销毁后端 socket（此时 NAT 映射还在，RST 才能回到客户端），再清 conntrack。
	// 10.0.0.128/25 仍在白名单中，只能清理 10.0.0.0/25 上的连接；已经关闭的连接没有 socket 可断。
	want := []string{
		"list 10.0.0.0/24 tcp 35353",
		"list 10.0.0.0/24 udp 35353",
		"destroy 10.0.0.5:5000 10.0.0.6:5001",
		"conntrack 10.0.0.0/25 tcp 35353",
		"conntrack 10.0.0.0/25 udp 35353",
	}
	if calls := e.killer.take(); !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}

	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.do(t, "DELETE", "/v1/allowlist/10.0.0.128%2F25?kill=1", "")
	if calls := e.killer.take(); len(calls) != 0 {
		t.Errorf("fully covered prefix should not kill flows: %q", calls)
	}
}

// 删除很宽的网段时会剩下很多区间，只有确实存在连接的才需要清理。
func TestDeleteKillSkipsRegionsWithoutFlows(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"0.0.0.0/0","force":true}`)
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"198.51.100.7"}`)
	e.killer.conns = flowsFrom("10.0.0.5:5000", "198.51.100.7:5001")
	code, out := e.do(t, "DELETE", "/v1/allowlist/0.0.0.0%2F0?kill=true", "")
	if code != http.StatusOK || out["killed_connections"].(float64) != 1 {
		t.Fatalf("delete: %d %v", code, out)
	}
	want := []string{"list 0.0.0.0/0 tcp 35353", "list 0.0.0.0/0 udp 35353", "destroy 10.0.0.5:5000", "conntrack 0.0.0.0/1 tcp 35353"}
	if calls := e.killer.take(); !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
}

func TestDeleteKillWithoutSocketDestroy(t *testing.T) {
	e := setup(t, "")
	e.killer.conns = flowsFrom("10.0.0.5:5000")
	e.killer.destroyErr = errors.New("1 tcp sockets were not destroyed")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	// 内核不支持销毁 socket 时仍清理 conntrack，返回 200 并带上警告。
	code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", "")
	if code != 200 || out["killed_connections"].(float64) != 1 {
		t.Fatalf("delete: %d %v", code, out)
	}
	if w, _ := out["warnings"].([]any); len(w) != 1 || !strings.Contains(w[0].(string), "not destroyed") {
		t.Errorf("warnings = %v", out["warnings"])
	}
	// 审计要能看出这次没有完全断开。
	if rec := e.lastAudit(t); rec["action"] != "kill" || !strings.Contains(rec["detail"].(string), "incomplete=true") {
		t.Errorf("audit = %v, want an incomplete kill", rec)
	}
}

func TestDeleteKillUDPOnlySkipsSocketDestroy(t *testing.T) {
	e := setup(t, "")
	e.srvHandler.Forwards = []config.Forward{{Name: "dns", ListenPort: 5353, TargetPort: 53, Protocols: []string{"udp"}}}
	e.killer.udp = flowsFrom("10.0.0.5:5000")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", "")
	if calls, want := e.killer.take(), []string{"list 10.0.0.0/24 udp 5353", "conntrack 10.0.0.0/24 udp 5353"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
}

// 查不到连接时无法重置，但仍要清理 conntrack，并把没做到的部分告诉调用方。
func TestDeleteKillWhenListingFails(t *testing.T) {
	e := setup(t, "")
	e.killer.listErr = errors.New("conntrack -L failed")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", "")
	if w, _ := out["warnings"].([]any); code != http.StatusOK || len(w) != 2 || !strings.Contains(w[0].(string), "conntrack -L failed") {
		t.Errorf("delete: %d %v", code, out)
	}
	want := []string{"list 10.0.0.0/24 tcp 35353", "list 10.0.0.0/24 udp 35353", "conntrack 10.0.0.0/24 tcp 35353", "conntrack 10.0.0.0/24 udp 35353"}
	if calls := e.killer.take(); !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
}

// 条目已经删除（或到期）之后，仍然可以用同一个请求断开残留的连接。
func TestDeleteKillCanBeRepeated(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.killer.conns = flowsFrom("10.0.0.5:5000")
	if code, _ := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24", ""); code != http.StatusOK {
		t.Fatalf("delete without kill: %d", code)
	}
	if calls := e.killer.take(); len(calls) != 0 {
		t.Fatalf("delete without kill touched connections: %q", calls)
	}

	code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", "", "X-Xgate-Actor", "ops")
	if deleted, present := out["deleted"]; code != http.StatusOK || !present || deleted != nil || out["reset_sockets"].(float64) != 1 {
		t.Fatalf("kill after delete: %d %v", code, out)
	}
	rec := e.lastAudit(t)
	if rec["action"] != "kill" || rec["detail"] != "reset_sockets=1 killed_connections=1" || !strings.HasPrefix(rec["actor"].(string), "ops@") {
		t.Errorf("audit = %v", rec)
	}

	// 没有残留连接时什么都没做，仍是 404，也不写审计。
	if code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", ""); code != http.StatusNotFound {
		t.Errorf("nothing left to close: %d %v, want 404", code, out)
	}
	if again := e.lastAudit(t); again["id"] != rec["id"] {
		t.Errorf("no-op kill was audited: %v", again)
	}

	// 不是条目、但仍被其它条目覆盖的地址：不能断开，返回 404。
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.killer.conns = flowsFrom("10.0.0.5:5000")
	e.killer.take()
	if code, _ := e.do(t, "DELETE", "/v1/allowlist/10.0.0.5?kill=true", ""); code != http.StatusNotFound {
		t.Errorf("covered address: %d, want 404", code)
	}
	if calls := e.killer.take(); len(calls) != 0 {
		t.Errorf("connections of an allowed address were touched: %q", calls)
	}
}

func TestDeleteKillAfterSyncFailure(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.killer.conns = flowsFrom("10.0.0.5:5000")
	e.nft.err = errors.New("nft unavailable")
	// 内核里还是旧白名单，这时断开没有意义（客户端会立刻重连），要明确告诉调用方重试。
	code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", "")
	if code != http.StatusInternalServerError || !strings.Contains(out["error"].(string), "repeat the request") {
		t.Fatalf("delete while nft fails: %d %v", code, out)
	}
	if calls := e.killer.take(); len(calls) != 0 {
		t.Fatalf("connections closed before the kernel was in sync: %q", calls)
	}
	e.nft.err = nil
	if code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?kill=true", ""); code != http.StatusOK || out["reset_sockets"].(float64) != 1 {
		t.Errorf("retry: %d %v", code, out)
	}
}

// 客户端中途断开后，已经开始的变更必须做完，包括断开连接。
func TestChangeSurvivesClientDisconnect(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.killer.conns = flowsFrom("10.0.0.5:5000")
	e.nft.entered, e.nft.linger = make(chan struct{}, 1), 300*time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		req, _ := http.NewRequestWithContext(ctx, "DELETE", e.srv.URL+"/v1/allowlist/10.0.0.0%2F24?kill=true", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Error("request finished before the client disconnected")
		}
	}()
	<-e.nft.entered // 条目已经删除，正在同步内核
	cancel()
	<-gone

	var rec map[string]any
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if rec = e.lastAudit(t); rec["action"] == "kill" {
			break
		}
	}
	if rec["action"] != "kill" || rec["detail"] != "reset_sockets=1 killed_connections=1" {
		t.Errorf("last audit = %v, want the finished kill", rec)
	}
	if st := e.srvHandler.Rec.Status(); !st.OK() {
		t.Errorf("sync was cancelled together with the client: %+v", st)
	}
}

func TestKillParam(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	for _, q := range []string{"kill=yes", "kill=on", "kill=", "kill", "kill=tru", "kill=true;x=1", "kill=%zz"} {
		if code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?"+q, ""); code != http.StatusBadRequest {
			t.Errorf("?%s: %d %v, want 400", q, code, out)
		}
	}
	if _, out := e.do(t, "GET", "/v1/allowlist", ""); len(out["entries"].([]any)) != 1 {
		t.Fatalf("a rejected request must not delete the entry: %v", out)
	}
	for q, wantKill := range map[string]bool{"kill=true": true, "kill=1": true, "kill=false": false, "kill=0": false, "": false} {
		e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
		e.killer.take()
		if code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F24?"+q, ""); code != http.StatusOK {
			t.Errorf("?%s: %d %v, want 200", q, code, out)
		}
		if killed := len(e.killer.take()) > 0; killed != wantKill {
			t.Errorf("?%s: killed = %v, want %v", q, killed, wantKill)
		}
	}
}

func TestAuth(t *testing.T) {
	e := setup(t, "s3cret")
	if code, _ := e.do(t, "GET", "/v1/allowlist", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code, _ := e.do(t, "GET", "/v1/allowlist", "", "Authorization", "Bearer wrong"); code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", code)
	}
	if code, _ := e.do(t, "GET", "/v1/allowlist", "", "Authorization", "Bearer s3cret"); code != http.StatusOK {
		t.Errorf("good token: %d", code)
	}
	// healthz 不需要鉴权；还没同步过时应报告 degraded。
	if code, out := e.do(t, "GET", "/healthz", ""); code != http.StatusServiceUnavailable || out["status"] != "degraded" {
		t.Errorf("healthz before sync: %d %v", code, out)
	}
	if code, _ := e.do(t, "POST", "/v1/allowlist:sync", "", "Authorization", "Bearer s3cret"); code != http.StatusOK {
		t.Errorf("manual sync: %d", code)
	}
	if code, _ := e.do(t, "GET", "/healthz", ""); code != http.StatusOK {
		t.Errorf("healthz after sync: %d", code)
	}
}

func TestSyncFailureReported(t *testing.T) {
	e := setup(t, "")
	e.nft.err = errors.New("nft unavailable")
	code, out := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	if code != http.StatusInternalServerError || !strings.Contains(out["error"].(string), "change stored") {
		t.Fatalf("got %d %v", code, out)
	}
	e.nft.err = nil
	if _, out := e.do(t, "GET", "/v1/allowlist", ""); len(out["entries"].([]any)) != 1 {
		t.Errorf("entry should be persisted despite sync failure: %v", out)
	}
}

func TestTimesAreUTC(t *testing.T) {
	e := setup(t, "")
	// 时钟处于非 UTC 时区，输出仍必须统一为 UTC。
	e.now = time.Date(2026, 10, 2, 20, 0, 0, 0, time.FixedZone("CST", 8*3600))
	_, add := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24","ttl":"1h"}`)
	_, list := e.do(t, "GET", "/v1/allowlist", "")
	_, health := e.do(t, "GET", "/healthz", "")
	_, audit := e.do(t, "GET", "/v1/audit", "")

	entry := add["entry"].(map[string]any)
	sync := add["sync"].(map[string]any)
	got := map[string]any{
		"entry.created_at":  entry["created_at"],
		"entry.expires_at":  entry["expires_at"],
		"sync.last_attempt": sync["last_attempt"],
		"sync.last_success": sync["last_success"],
		"list.expires_at":   list["entries"].([]any)[0].(map[string]any)["expires_at"],
		"health.last_sync":  health["last_success"],
		"audit.time":        audit["records"].([]any)[0].(map[string]any)["time"],
	}
	for name, v := range got {
		ts, _ := v.(string)
		if !strings.HasSuffix(ts, "Z") {
			t.Errorf("%s = %q, want a UTC timestamp", name, ts)
		}
	}
	if entry["expires_at"] != "2026-10-02T13:00:00Z" {
		t.Errorf("expires_at = %v, want 2026-10-02T13:00:00Z", entry["expires_at"])
	}
}

func TestCrossOriginBrowserRequestsRejected(t *testing.T) {
	e := setup(t, "")
	cases := []struct {
		name, method, path string
		hdr                []string
		want               int
	}{
		{"cross-site simple POST", "POST", "/v1/allowlist",
			[]string{"Content-Type", "text/plain", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"Origin mismatch without Sec-Fetch-Site", "POST", "/v1/allowlist",
			[]string{"Origin", "https://evil.example"}, http.StatusForbidden},
		{"cross-site sync", "POST", "/v1/allowlist:sync", []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"cross-site delete", "DELETE", "/v1/allowlist/10.0.0.0%2F24", []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"non-browser client (curl)", "POST", "/v1/allowlist", nil, http.StatusCreated},
		{"same-origin browser", "POST", "/v1/allowlist", []string{"Sec-Fetch-Site", "same-origin"}, http.StatusOK},
		{"cross-site GET is safe", "GET", "/v1/allowlist", []string{"Sec-Fetch-Site", "cross-site"}, http.StatusOK},
	}
	for _, c := range cases {
		code, out := e.do(t, c.method, c.path, `{"cidr":"10.0.0.0/24"}`, c.hdr...)
		if code != c.want {
			t.Errorf("%s: got %d %v, want %d", c.name, code, out, c.want)
		}
	}
	// 被拒绝的请求不能写入任何内容：只剩 curl 那次新增。
	if _, out := e.do(t, "GET", "/v1/audit", ""); len(out["records"].([]any)) != 2 {
		t.Errorf("audit = %v, want only the curl add and the same-origin update", out)
	}
}

func TestHealthzHidesSyncErrors(t *testing.T) {
	e := setup(t, "s3cret")
	e.nft.err = errors.New("nft -f -: exit status 1: Error: /etc/nftables/secret.nft")
	e.do(t, "POST", "/v1/allowlist:sync", "", "Authorization", "Bearer s3cret")

	code, out := e.do(t, "GET", "/healthz", "")
	if code != http.StatusServiceUnavailable || out["status"] != "degraded" {
		t.Fatalf("healthz: %d %v", code, out)
	}
	for k := range out {
		if k != "status" && k != "last_success" && k != "entries" && k != "elements" {
			t.Errorf("healthz exposes %q: %v", k, out)
		}
	}
	// 失败详情只能通过需要鉴权的 /v1/status 查看。
	if code, _ := e.do(t, "GET", "/v1/status", ""); code != http.StatusUnauthorized {
		t.Errorf("status without token: %d", code)
	}
	_, out = e.do(t, "GET", "/v1/status", "", "Authorization", "Bearer s3cret")
	if msg, _ := out["sync"].(map[string]any)["last_error"].(string); !strings.Contains(msg, "secret.nft") {
		t.Errorf("status = %v, want last_error", out)
	}
}

func TestMaxEntries(t *testing.T) {
	e := setup(t, "")
	e.srvHandler.MaxEntries = 2
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.1.0/24"}`)
	if code, out := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.2.0/24"}`); code != http.StatusConflict ||
		!strings.Contains(out["error"].(string), "allowlist is full") {
		t.Errorf("third entry: %d %v, want 409", code, out)
	}
	// 已有条目仍可更新；删除一条后可以再新增。
	if code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24","comment":"x"}`); code != http.StatusOK {
		t.Errorf("update at limit: %d, want 200", code)
	}
	e.do(t, "DELETE", "/v1/allowlist/10.0.1.0%2F24", "")
	if code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.2.0/24"}`); code != http.StatusCreated {
		t.Errorf("add after delete: %d, want 201", code)
	}
}

func TestKillRegionLimit(t *testing.T) {
	e := setup(t, "")
	e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/16"}`)
	// 300 个互不相邻的 /32 把 10.0.0.0/16 切成 300 多个区间。
	for i := 0; i < 300; i++ {
		e.do(t, "POST", "/v1/allowlist", fmt.Sprintf(`{"cidr":"10.0.%d.%d"}`, i/100, (i%100)*2+1))
	}
	code, out := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F16?kill=true", "")
	if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "limit 256") {
		t.Fatalf("delete with kill: %d %v, want 400", code, out)
	}
	if calls := e.killer.take(); len(calls) != 0 {
		t.Errorf("no process should be started: %q", calls)
	}
	// 被拒绝时不能删除条目；不带 kill 可以正常删除。
	if code, _ := e.do(t, "DELETE", "/v1/allowlist/10.0.0.0%2F16", ""); code != http.StatusOK {
		t.Errorf("delete without kill: %d, want 200 (entry must still exist)", code)
	}
}

func TestWritesQueueLimit(t *testing.T) {
	e := setup(t, "")
	e.srvHandler.maxQueued = 1
	e.nft.block, e.nft.entered = make(chan struct{}), make(chan struct{}, 1)

	first := make(chan int)
	go func() {
		code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24"}`)
		first <- code
	}()
	<-e.nft.entered // 第一个写请求正在同步，占住了唯一的名额
	if code, out := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.1.0/24"}`); code != http.StatusTooManyRequests {
		t.Errorf("second write: %d %v, want 429", code, out)
	}
	if code, _ := e.do(t, "GET", "/v1/allowlist", ""); code != http.StatusOK {
		t.Errorf("reads must not be limited: %d", code)
	}
	close(e.nft.block)
	if code := <-first; code != http.StatusCreated {
		t.Errorf("first write: %d, want 201", code)
	}
}

func TestParseTTL(t *testing.T) {
	const day = 24 * time.Hour
	limit := 365 * day
	cases := []struct {
		in      string
		max     time.Duration
		want    time.Duration
		wantErr bool
	}{
		{in: "30m", max: limit, want: 30 * time.Minute},
		{in: "7d", max: limit, want: 7 * day},
		{in: "365d", max: limit, want: 365 * day},
		{in: "8760h", max: limit, want: limit},
		{in: "366d", max: limit, wantErr: true},
		{in: "8761h", max: limit, wantErr: true},
		{in: "106751d", max: limit, wantErr: true}, // 约 292 年
		{in: "213504d", max: 0, wantErr: true},     // n*24h 溢出后绕回 1526s，曾被当作 25 分钟接受
		{in: "213505d", max: 0, wantErr: true},
		{in: "99999999999999999999d", max: 0, wantErr: true},
		{in: "9999999999h", max: 0, wantErr: true},  // ParseDuration 自身的溢出
		{in: "106751d", max: 0, want: 106751 * day}, // 不限制时，不溢出的值照常接受
		{in: "0d", max: limit, wantErr: true},
		{in: "-1d", max: limit, wantErr: true},
		{in: "soon", max: limit, wantErr: true},
	}
	for _, c := range cases {
		got, err := parseTTL(c.in, c.max)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseTTL(%q, %v) = %v, want error", c.in, c.max, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("parseTTL(%q, %v) = %v, %v; want %v", c.in, c.max, got, err, c.want)
		}
	}
}

func TestMaxTTL(t *testing.T) {
	e := setup(t, "")
	e.srvHandler.MaxTTL = 365 * 24 * time.Hour
	if code, out := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24","ttl":"366d"}`); code != http.StatusBadRequest ||
		!strings.Contains(out["error"].(string), "limits.max_ttl") {
		t.Errorf("366d: %d %v, want 400", code, out)
	}
	if code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.0.0/24","ttl":"365d"}`); code != http.StatusCreated {
		t.Errorf("365d: %d, want 201", code)
	}
	// 不设 ttl 的永久条目不受 max_ttl 限制。
	if code, _ := e.do(t, "POST", "/v1/allowlist", `{"cidr":"10.0.1.0/24"}`); code != http.StatusCreated {
		t.Errorf("permanent entry: %d, want 201", code)
	}
}

func TestParseTTLMessages(t *testing.T) {
	// 没有配置上限时，天数溢出不能被说成超过了 limits.max_ttl。
	_, err := parseTTL("213504d", 0)
	if err == nil || !strings.Contains(err.Error(), "too large") || strings.Contains(err.Error(), "max_ttl") {
		t.Errorf("overflow without a limit: %v", err)
	}
	_, err = parseTTL("366d", 365*24*time.Hour)
	if err == nil || !strings.Contains(err.Error(), "limits.max_ttl") || !strings.Contains(err.Error(), "8760h") {
		t.Errorf("over the limit: %v", err)
	}
}
