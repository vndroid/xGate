// Package conntrack 在删除白名单时查找和清理已建立连接的 conntrack 记录，
// 否则这些连接会依靠已有的 NAT 映射继续存活。
package conntrack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/vndroid/xGate/internal/sockets"
)

// Flow 描述一类连接：来源在 Src 内、原始目的端口为 DPort。
type Flow struct {
	Src   netip.Prefix
	Proto string // tcp 或 udp
	DPort uint16
}

// Conn 是 conntrack 中的一条记录。
type Conn struct {
	Client netip.Addr   // 客户端地址，用来判断它是否还在白名单内
	Socket sockets.Conn // 地址转换之后的地址，也就是本机后端上的 socket
	Closed bool         // TCP 连接已经结束，后端上没有 socket 可断
}

type Killer interface {
	// List 返回匹配的 conntrack 记录。
	List(ctx context.Context, f Flow) ([]Conn, error)
	// Kill 删除匹配的 conntrack 记录，返回删除条数。
	Kill(ctx context.Context, f Flow) (int, error)
}

// CmdKiller 调用 conntrack-tools（需要 1.4.5+ 以支持 --mask-src）。
type CmdKiller struct {
	Binary string
}

func (c CmdKiller) List(ctx context.Context, f Flow) ([]Conn, error) {
	args := Args("-L", f)
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", c.Binary, strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return parseConns(stdout.String())
}

var deletedRe = regexp.MustCompile(`(\d+) flow entries have been deleted`)

func (c CmdKiller) Kill(ctx context.Context, f Flow) (int, error) {
	args := Args("-D", f)
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	// 没有匹配记录时 conntrack 以非零状态退出，但仍会输出 "0 flow entries ..."。
	if m := deletedRe.FindSubmatch(out.Bytes()); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%s %s: %w: %s", c.Binary, strings.Join(args, " "), err, bytes.TrimSpace(out.Bytes()))
	}
	return 0, nil
}

// Args 返回 conntrack 命令行参数，op 为 -L（列出）或 -D（删除）。
func Args(op string, f Flow) []string {
	family, bits := "ipv4", 32
	if f.Src.Addr().Is6() {
		family, bits = "ipv6", 128
	}
	mask, _ := netip.AddrFromSlice(net.CIDRMask(f.Src.Bits(), bits))
	return []string{
		op, "-f", family, "-p", f.Proto,
		"-s", f.Src.Addr().String(), "--mask-src", mask.String(),
		"--orig-port-dst", strconv.Itoa(int(f.DPort)),
	}
}

// parseConns 解析 conntrack -L 的输出。每行有两组地址，依次是客户端发起的方向和回复方向：
//
//	tcp 6 431999 ESTABLISHED src=C dst=S sport=1024 dport=35353 src=S dst=C sport=8080 dport=1024 [ASSURED] mark=0 use=1
//
// 回复方向是地址转换之后、后端实际看到的地址：源是后端 socket 的本地地址，目的是对端。
func parseConns(out string) ([]Conn, error) {
	var conns []Conn
	for line := range strings.Lines(out) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		addrs := map[string][]string{}
		closed := false
		for _, tok := range strings.Fields(line) {
			if k, v, ok := strings.Cut(tok, "="); ok {
				addrs[k] = append(addrs[k], v)
			} else if tok == "TIME_WAIT" || tok == "CLOSE" {
				closed = true
			}
		}
		conn, err := newConn(addrs["src"], addrs["dst"], addrs["sport"], addrs["dport"])
		if err != nil {
			return nil, fmt.Errorf("unexpected conntrack output %q: %w", strings.TrimSpace(line), err)
		}
		conn.Closed = closed
		conns = append(conns, conn)
	}
	return conns, nil
}

// newConn 的每个参数都依次包含两个方向的值。
func newConn(src, dst, sport, dport []string) (Conn, error) {
	if len(src) != 2 || len(dst) != 2 || len(sport) != 2 || len(dport) != 2 {
		return Conn{}, errors.New("want two address tuples")
	}
	client, err1 := netip.ParseAddr(src[0])
	local, err2 := netip.ParseAddrPort(net.JoinHostPort(src[1], sport[1]))
	peer, err3 := netip.ParseAddrPort(net.JoinHostPort(dst[1], dport[1]))
	if err := errors.Join(err1, err2, err3); err != nil {
		return Conn{}, err
	}
	return Conn{Client: client, Socket: sockets.Conn{Local: local, Peer: peer}}, nil
}
