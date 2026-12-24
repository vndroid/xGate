package sockets

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func conn(local, peer string) Conn {
	return Conn{Local: netip.MustParseAddrPort(local), Peer: netip.MustParseAddrPort(peer)}
}

func TestArgs(t *testing.T) {
	cases := []struct {
		kill  bool
		batch []Conn
		want  string
	}{
		{true, []Conn{conn("10.0.0.1:8080", "198.51.100.7:40000"), conn("10.0.0.1:8080", "198.51.100.8:40001")},
			"-H -t -n -K exclude time-wait exclude listening src 10.0.0.1:8080 and ( dst 198.51.100.7:40000 or dst 198.51.100.8:40001 )"},
		{false, []Conn{conn("[fd00::1]:22", "[2001:db8::7]:40000")},
			"-H -t -n exclude time-wait exclude listening src [fd00::1]:22 and ( dst [2001:db8::7]:40000 )"},
	}
	for _, c := range cases {
		if got := strings.Join(Args(c.kill, c.batch), " "); got != c.want {
			t.Errorf("Args(%v, %v) = %s, want %s", c.kill, c.batch, got, c.want)
		}
	}
}

func TestBatches(t *testing.T) {
	var conns []Conn
	for i := range 5 {
		conns = append(conns,
			conn("10.0.0.1:8080", fmt.Sprintf("198.51.100.7:%d", 40000+i)),
			conn("10.0.0.2:8080", fmt.Sprintf("198.51.100.7:%d", 40000+i)))
	}
	conns = append(conns, conns[0]) // 重复的连接只处理一次

	seen := map[Conn]int{}
	got := batches(conns, 3)
	for _, b := range got {
		if len(b) == 0 || len(b) > 3 {
			t.Errorf("batch size %d, want 1-3", len(b))
		}
		for _, c := range b {
			seen[c]++
			if c.Local != b[0].Local {
				t.Errorf("batch mixes local addresses: %v", b)
			}
		}
	}
	if len(got) != 4 || len(seen) != 10 {
		t.Errorf("got %d batches with %d distinct conns, want 4 and 10", len(got), len(seen))
	}
	for c, n := range seen {
		if n != 1 {
			t.Errorf("%v appears %d times", c, n)
		}
	}
	if got := batches(nil, 3); len(got) != 0 {
		t.Errorf("batches(nil) = %v, want none", got)
	}
}

func TestCountLines(t *testing.T) {
	out := "ESTAB 0 0 10.0.0.1:22 10.0.0.2:5000\n\nESTAB 0 0 10.0.0.1:22 10.0.0.2:5001\n"
	if n := countLines([]byte(out)); n != 2 {
		t.Errorf("countLines = %d, want 2", n)
	}
	if n := countLines(nil); n != 0 {
		t.Errorf("countLines(nil) = %d, want 0", n)
	}
}
