//go:build linux

package secrecordhold

import (
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Tap is a packet socket on the loopback of the network namespace the caller
// is in, filtered in the kernel to TCP to or from a few ports.
type Tap struct {
	fd      int
	packets atomic.Uint64
	drops   atomic.Uint64
}

// The numbers of the kernel's ancillary BPF loads and the packet type of a
// copy the kernel makes of an outgoing frame.
const (
	skfAdOff     = 0xfffff000 // SKF_AD_OFF as an unsigned load offset (-0x1000)
	skfAdPktType = 4
	snapLen      = 262144
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Open brings the loopback up, opens the packet socket and attaches the
// filter. It needs CAP_NET_ADMIN and CAP_NET_RAW in the namespace's owner (the
// holder has both until it drops them). The returned error is plain: it says
// which step the machine refused.
func Open(ports []uint16) (*Tap, error) {
	if len(ports) == 0 {
		return nil, errors.New("no ports to follow")
	}
	idx, err := loUp()
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("this machine does not let Observer open a packet socket in the recorder's network space (%w)", err)
	}
	t := &Tap{fd: fd}
	fail := func(step string, err error) (*Tap, error) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("the recorder could not %s (%w)", step, err)
	}
	prog := Filter(ports)
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err != nil { //nolint:gosec // G115: a filter of a few dozen instructions
		return fail("attach its packet filter", err)
	}
	// The largest queue the kernel allows an unprivileged socket; the reader
	// empties it as fast as it fills.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<20)
	// A short receive timeout lets the reader notice that it was told to stop.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}); err != nil {
		return fail("set its read timeout", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: idx}); err != nil {
		return fail("bind to the loopback", err)
	}
	return t, nil
}

// loUp brings the namespace's loopback interface up and returns its index.
func loUp() (int, error) {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("the recorder could not open a socket to bring the loopback up (%w)", err)
	}
	defer func() { _ = unix.Close(s) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFFLAGS, ifr); err != nil {
		return 0, fmt.Errorf("the recorder could not read the loopback's state (%w)", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, ifr); err != nil {
		return 0, fmt.Errorf("the recorder could not bring the loopback up in its network space (%w)", err)
	}
	idx, err := unix.NewIfreq("lo")
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFINDEX, idx); err != nil {
		return 0, fmt.Errorf("the recorder could not find the loopback (%w)", err)
	}
	return int(idx.Uint32()), nil
}

// bpfOp is one instruction of the filter before its jumps are resolved: a
// conditional jumps to the label jt when it holds and to jf when it does not
// (an empty label is the next instruction), an unconditional jump goes to jt.
type bpfOp struct {
	code   uint16
	k      uint32
	jt, jf string
}

// Filter is the classic BPF program that lets through one copy of each TCP
// segment (the one the kernel makes as the frame is sent) of IPv4 or IPv6
// whose source or destination port is one of ports, and drops everything else,
// so traffic of other ports (the model proxy) never reaches the socket's
// queue. IPv6 segments with extension headers are not followed.
func Filter(ports []uint16) []unix.SockFilter {
	const (
		ldAbsW = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		ldAbsH = unix.BPF_LD | unix.BPF_H | unix.BPF_ABS
		ldAbsB = unix.BPF_LD | unix.BPF_B | unix.BPF_ABS
		ldIndH = unix.BPF_LD | unix.BPF_H | unix.BPF_IND
		ldxMsh = unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH
		jeq    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset   = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ja     = unix.BPF_JMP | unix.BPF_JA
		retK   = unix.BPF_RET | unix.BPF_K
	)
	var ops []bpfOp
	labels := map[string]int{}
	at := func(name string) { labels[name] = len(ops) }
	op := func(code uint16, k uint32, jt, jf string) { ops = append(ops, bpfOp{code, k, jt, jf}) }
	portsTo := func(label string) {
		for _, p := range ports {
			op(jeq, uint32(p), label, "")
		}
	}

	op(ldAbsW, skfAdOff+skfAdPktType, "", "")
	op(jeq, unix.PACKET_OUTGOING, "", "drop")
	op(ldAbsH, 12, "", "")
	op(jeq, 0x0800, "v4", "")
	op(jeq, 0x86dd, "v6", "drop")

	at("v4")
	op(ldAbsB, 23, "", "")
	op(jeq, 6, "", "drop")
	op(ldAbsH, 20, "", "")
	op(jset, 0x1fff, "drop", "")
	op(ldxMsh, 14, "", "")
	op(ldIndH, 14, "", "") // source port, after the header X bytes long
	portsTo("accept")
	op(ldIndH, 16, "", "") // destination port
	portsTo("accept")
	op(ja, 0, "drop", "")

	at("v6")
	op(ldAbsB, 20, "", "")
	op(jeq, 6, "", "drop")
	op(ldAbsH, 54, "", "")
	portsTo("accept")
	op(ldAbsH, 56, "", "")
	portsTo("accept")

	at("drop")
	op(retK, 0, "", "")
	at("accept")
	op(retK, snapLen, "", "")

	out := make([]unix.SockFilter, len(ops))
	for i, o := range ops {
		f := unix.SockFilter{Code: o.code, K: o.k}
		target := func(l string) int {
			if l == "" {
				return i + 1
			}
			return labels[l]
		}
		switch {
		case o.code == ja:
			f.K = uint32(target(o.jt) - i - 1) //nolint:gosec // G115: a forward jump inside a short program
		case o.code&0x07 == unix.BPF_JMP:
			f.Jt = uint8(target(o.jt) - i - 1) //nolint:gosec // G115: at most a few dozen instructions
			f.Jf = uint8(target(o.jf) - i - 1) //nolint:gosec // G115: see above
		}
		out[i] = f
	}
	return out
}

// Read reads frames until Stop is called and the socket is empty. For each
// frame it calls onFrame with a slice that is only valid during the call.
func (t *Tap) Read(stop *atomic.Bool, onFrame func(frame []byte, at time.Time)) {
	buf := make([]byte, snapLen+64)
	for {
		n, _, err := unix.Recvfrom(t.fd, buf, 0)
		switch {
		case err == nil:
			onFrame(buf[:n], time.Now())
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
			if stop.Load() {
				return
			}
		default:
			return
		}
	}
}

// Counts returns the packet socket's counters since the last call added to the
// totals: packets that passed the filter, and packets the kernel dropped for
// want of room in the queue.
func (t *Tap) Counts() (packets, drops uint64) {
	if st, err := unix.GetsockoptTpacketStats(t.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
		t.packets.Add(uint64(st.Packets))
		t.drops.Add(uint64(st.Drops))
	}
	return t.packets.Load(), t.drops.Load()
}

// Close closes the socket.
func (t *Tap) Close() error { return unix.Close(t.fd) }
