// Package sockets 在删除白名单时主动断开已建立的 TCP 连接。
//
// 只清理 conntrack 时，连接的后续报文不再做地址转换，两端都收不到任何通知：
// 客户端会一直挂着，后端的 socket 也要等 TCP 重传超时（约 15 分钟，空闲连接则永远不会）
// 才会释放。这里通过 SOCK_DESTROY（`ss -K`）销毁本机后端上对应的 socket，内核会向两端
// 各发一个 RST。必须在清理 conntrack 之前调用，RST 才能被反向转换回监听端口、到达客户端。
package sockets

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

// Conn 是后端上的一条 TCP 连接，两个地址都是后端 socket 看到的（地址转换之后的）地址。
type Conn struct {
	Local netip.AddrPort
	Peer  netip.AddrPort
}

// Destroyer 销毁本机上指定的 TCP socket。
//
// 必须逐条给出连接，不能按网段匹配：监听 socket 的对端是 0.0.0.0 或 ::，会被 /0 这样的
// 网段匹配到，销毁它等于让后端下线；按网段还会误伤本机访问后端的连接、不经 xgate 的直连，
// 以及 ::/0 下以 IPv4-mapped 地址出现的 IPv4 连接。
type Destroyer interface {
	// Destroy 返回被销毁的 socket 数。内核不支持 SOCK_DESTROY
	// （未开启 CONFIG_INET_DIAG_DESTROY）时，socket 会残留，此时返回错误。
	Destroy(ctx context.Context, conns []Conn) (int, error)
}

// CmdDestroyer 调用 iproute2 的 ss。
type CmdDestroyer struct {
	Binary string
}

// maxPeersPerRun 是一次 ss 调用中的对端数。内核里过滤程序的长度上限是 64 KiB，
// 每个 IPv6 对端占 36 字节。
const maxPeersPerRun = 500

func (c CmdDestroyer) Destroy(ctx context.Context, conns []Conn) (int, error) {
	killed, left := 0, 0
	for _, batch := range batches(conns, maxPeersPerRun) {
		out, err := c.run(ctx, true, batch)
		if err != nil {
			return killed, err
		}
		killed += countLines(out)
		// ss -K 在内核不支持时不会报错，只是什么也不做，所以再查一次确认。
		if out, err = c.run(ctx, false, batch); err != nil {
			return killed, err
		}
		left += countLines(out)
	}
	if left > 0 {
		return killed, fmt.Errorf("%d tcp sockets were not destroyed (kernel without CONFIG_INET_DIAG_DESTROY?)", left)
	}
	return killed, nil
}

// batches 把连接按本地地址分组，每组最多 size 条，这样一次调用只需要写一个本地地址。
func batches(conns []Conn, size int) [][]Conn {
	sorted := slices.Clone(conns)
	slices.SortFunc(sorted, func(a, b Conn) int {
		if c := a.Local.Compare(b.Local); c != 0 {
			return c
		}
		return a.Peer.Compare(b.Peer)
	})
	var out [][]Conn
	for _, conn := range slices.Compact(sorted) {
		if n := len(out); n > 0 && len(out[n-1]) < size && out[n-1][0].Local == conn.Local {
			out[n-1] = append(out[n-1], conn)
		} else {
			out = append(out, []Conn{conn})
		}
	}
	return out
}

func (c CmdDestroyer) run(ctx context.Context, kill bool, batch []Conn) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Binary, Args(kill, batch)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s (%d sockets on %s): %w: %s", c.Binary, len(batch), batch[0].Local, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Args 返回 ss 的命令行参数。batch 不能为空，且本地地址都相同。
// TIME_WAIT 的 socket 已经没有连接可断；排除监听 socket 只是再加一道保险。
func Args(kill bool, batch []Conn) []string {
	args := []string{"-H", "-t", "-n"}
	if kill {
		args = append(args, "-K")
	}
	args = append(args, "exclude", "time-wait", "exclude", "listening", "src", batch[0].Local.String(), "and", "(")
	for i, conn := range batch {
		if i > 0 {
			args = append(args, "or")
		}
		args = append(args, "dst", conn.Peer.String())
	}
	return append(args, ")")
}

func countLines(b []byte) int {
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}
