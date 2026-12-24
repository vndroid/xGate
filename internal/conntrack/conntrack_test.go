package conntrack

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vndroid/xGate/internal/sockets"
)

func TestArgs(t *testing.T) {
	cases := []struct {
		op   string
		f    Flow
		want string
	}{
		{
			op:   "-D",
			f:    Flow{Src: netip.MustParsePrefix("198.51.100.0/24"), Proto: "tcp", DPort: 35353},
			want: "-D -f ipv4 -p tcp -s 198.51.100.0 --mask-src 255.255.255.0 --orig-port-dst 35353",
		},
		{
			op:   "-L",
			f:    Flow{Src: netip.MustParsePrefix("2001:db8::/32"), Proto: "udp", DPort: 53},
			want: "-L -f ipv6 -p udp -s 2001:db8:: --mask-src ffff:ffff:: --orig-port-dst 53",
		},
	}
	for _, c := range cases {
		if got := strings.Join(Args(c.op, c.f), " "); got != c.want {
			t.Errorf("Args(%s, %+v) = %s, want %s", c.op, c.f, got, c.want)
		}
	}
}

func TestParseConns(t *testing.T) {
	// 取自 conntrack 1.4.8 的实际输出：开启流量统计时每组地址后面带有 packets 和 bytes；
	// 源端口冲突时，后端看到的客户端端口（第二组）和原始端口不同；offload 的连接不显示超时。
	out := `tcp      6 118 TIME_WAIT src=10.99.0.2 dst=10.99.0.1 sport=45453 dport=35354 packets=5 bytes=268 src=10.99.0.1 dst=10.99.0.2 sport=8081 dport=45453 packets=4 bytes=221 [ASSURED] mark=0 use=1
tcp      6 8 CLOSE src=10.99.0.2 dst=10.99.0.1 sport=45454 dport=35354 src=10.99.0.1 dst=10.99.0.2 sport=8081 dport=45454 [ASSURED] mark=0 use=1
tcp      6 431999 ESTABLISHED src=10.99.0.2 dst=10.99.0.1 sport=54155 dport=35354 packets=4 bytes=216 src=10.99.0.1 dst=10.99.0.2 sport=8081 dport=1024 packets=3 bytes=174 [ASSURED] mark=0 use=1
tcp      6 60 CLOSE_WAIT src=fd99::2 dst=fd99::1 sport=46849 dport=35354 src=fd99::1 dst=fd99::2 sport=8081 dport=46849 [ASSURED] mark=0 use=1
tcp      6 ESTABLISHED src=10.99.0.3 dst=10.99.0.1 sport=5000 dport=35354 src=10.99.0.1 dst=10.99.0.9 sport=8081 dport=5000 [OFFLOAD] mark=0 use=2
udp      17 29 src=10.99.0.2 dst=10.99.0.1 sport=6000 dport=35353 [UNREPLIED] src=10.99.0.1 dst=10.99.0.2 sport=8080 dport=6000 mark=0 use=1

`
	conn := func(client, local, peer string, closed bool) Conn {
		return Conn{Client: netip.MustParseAddr(client), Closed: closed, Socket: sockets.Conn{
			Local: netip.MustParseAddrPort(local), Peer: netip.MustParseAddrPort(peer)}}
	}
	want := []Conn{
		conn("10.99.0.2", "10.99.0.1:8081", "10.99.0.2:45453", true),
		conn("10.99.0.2", "10.99.0.1:8081", "10.99.0.2:45454", true),
		conn("10.99.0.2", "10.99.0.1:8081", "10.99.0.2:1024", false),
		conn("fd99::2", "[fd99::1]:8081", "[fd99::2]:46849", false),
		conn("10.99.0.3", "10.99.0.1:8081", "10.99.0.9:5000", false), // 另外做了源地址转换
		conn("10.99.0.2", "10.99.0.1:8080", "10.99.0.2:6000", false),
	}
	got, err := parseConns(out)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("parseConns = %v, %v\nwant %v", got, err, want)
	}
	if got, err := parseConns(""); err != nil || len(got) != 0 {
		t.Errorf("empty output = %v, %v", got, err)
	}
	// 认不出的内容必须报错，否则连接没断开也不会有任何提示。
	for _, bad := range []string{
		"tcp 6 100 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 sport=1 dport=2",
		"tcp 6 100 ESTABLISHED src=a dst=b sport=1 dport=2 src=c dst=d sport=3 dport=4",
		"something else",
	} {
		if got, err := parseConns(bad); err == nil {
			t.Errorf("parseConns(%q) = %v, want error", bad, got)
		}
	}
}
