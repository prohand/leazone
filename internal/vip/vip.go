//go:build linux

// Package vip moves the cluster's virtual IP: the primary adds the address
// to its interface (NET_ADMIN) and announces it with gratuitous ARP
// (NET_RAW), so switches and clients update their tables at once.
package vip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Manager adds or removes the VIP.
type Manager struct {
	Prefix    netip.Prefix
	Interface string
	// Life is how long the kernel keeps the VIP when nobody calls Ensure any
	// more: a crashed or frozen process cannot remove it, and the other node
	// takes it meanwhile. nil or 0: until Down. Called without m.mu.
	Life func() time.Duration
	log  *slog.Logger

	mu      sync.Mutex
	renewed time.Time // last time the kernel was told Life
	want    bool      // this node must hold the VIP (Up called, not Down since)
	up      bool
	lastErr string
}

// New returns a manager (nil when no VIP is configured).
func New(cidr, iface string, log *slog.Logger) (*Manager, error) {
	if cidr == "" {
		return nil, nil
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	return &Manager{Prefix: p, Interface: iface, log: log}, nil
}

// Status reports whether this node holds the VIP and the last error.
func (m *Manager) Status() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.up, m.lastErr
}

// labelSuffix marks the VIP added by Leazone ("eno1:lz"), so that a stale
// VIP can be told from an address of the host.
const labelSuffix = ":lz"

// longLabel marks the VIP when "<interface>:lz" does not fit in the kernel
// limit (15 characters), e.g. "enp0s31f6.100": the interface name alone
// could not tell our VIP from an address of the host after a crash.
const longLabel = "leazone:vip"

// label is the address label of the VIP: "<interface>:lz" when it fits,
// else longLabel (the kernel accepts any label).
func (m *Manager) label() string {
	if l := m.Interface + labelSuffix; len(l) <= 15 {
		return l
	}
	return longLabel
}

func (m *Manager) addr() *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(m.Prefix.Addr().AsSlice()), Mask: net.CIDRMask(m.Prefix.Bits(), 32)},
		Label: m.label()}
}

// minLife: the kernel counts in seconds and may be one second late.
const minLife = 2 * time.Second

func (m *Manager) life() time.Duration {
	if m.Life == nil {
		return 0
	}
	if d := m.Life(); d > 0 {
		return max(d, minLife)
	}
	return 0
}

// existing returns the VIP address if it is already on the link.
func (m *Manager) existing(link netlink.Link) (*netlink.Addr, error) {
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	ip := net.IP(m.Prefix.Addr().AsSlice())
	for i := range addrs {
		if addrs[i].IP.Equal(ip) {
			return &addrs[i], nil
		}
	}
	return nil, nil
}

// leazoneAddr reports whether an address equal to the VIP may have been
// added by Leazone: it carries our label, or it is a secondary address of
// its subnet (the VIP sits next to the host's own address). A primary,
// unlabeled address is the host's own: it is never removed (a wrong
// LEAZONE_VIP must not cut the host from the network).
func (m *Manager) leazoneAddr(a *netlink.Addr) bool {
	return a.Label == m.label() || a.Flags&unix.IFA_F_SECONDARY != 0
}

// ErrHostAddress is returned when the VIP is an address of the host itself.
var ErrHostAddress = errors.New("l'IP virtuelle est déjà une adresse de l'hôte (adresse principale non gérée par Leazone) : " +
	"elle n'est ni ajoutée ni retirée ; l'IP virtuelle doit être une adresse libre")

// Up adds the VIP and sends 3 gratuitous ARP.
func (m *Manager) Up() error {
	life := m.life()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.want, m.lastErr = true, ""
	return m.add(life)
}

// Ensure puts the VIP back when it is missing: removed from outside (network
// service restarted, VLAN created again) or not added by Up (interface not
// ready), and renews its lifetime (see Life). After Down, it removes the VIP that could not be removed, so it can
// be called at any time.
func (m *Manager) Ensure() error {
	life := m.life()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.want {
		if m.up {
			return m.remove()
		}
		return nil
	}
	if m.up {
		if link, err := netlink.LinkByName(m.Interface); err == nil {
			cur, err := m.existing(link)
			switch {
			case err != nil:
				return nil // unknown: checked again next time
			case cur != nil:
				return m.renew(link, cur, life)
			}
		}
		m.log.Warn("virtual IP missing from the interface, adding it again", "vip", m.Prefix, "interface", m.Interface)
		m.up = false
	}
	return m.add(life)
}

// renew restarts the lifetime of the VIP cur, well before its end but not at
// each call: the kernel tells every listener of the host (m.mu held).
func (m *Manager) renew(link netlink.Link, cur *netlink.Addr, life time.Duration) error {
	if life == 0 && cur.ValidLft == 0 || time.Since(m.renewed) < life/4 {
		return nil
	}
	if err := netlink.AddrReplace(link, m.addrFor(life)); err != nil {
		return m.fail(fmt.Errorf("IP virtuelle non prolongée : %w", err))
	}
	m.renewed, m.lastErr = time.Now(), ""
	return nil
}

// addrFor is addr with a lifetime (0: none).
func (m *Manager) addrFor(life time.Duration) *netlink.Addr {
	a := m.addr()
	a.ValidLft = int((life + time.Second - 1) / time.Second)
	a.PreferedLft = a.ValidLft
	return a
}

// add adds the VIP and announces it (m.mu held).
func (m *Manager) add(life time.Duration) error {
	link, err := netlink.LinkByName(m.Interface)
	if err != nil {
		return m.fail(fmt.Errorf("interface %s introuvable pour l'IP virtuelle", m.Interface))
	}
	if cur, err := m.existing(link); err == nil && cur != nil && !m.up && !m.leazoneAddr(cur) {
		return m.fail(ErrHostAddress)
	}
	// Replace: one left by a previous run gets the lifetime too.
	if err := netlink.AddrReplace(link, m.addrFor(life)); err != nil {
		if errors.Is(err, syscall.EPERM) {
			return m.fail(errors.New("impossible d'ajouter l'IP virtuelle : capability NET_ADMIN manquante"))
		}
		return m.fail(err)
	}
	m.up, m.lastErr, m.renewed = true, "", time.Now()
	m.log.Info("virtual IP added", "vip", m.Prefix, "interface", m.Interface)
	go m.announce(func() error { return gratuitousARP(link, m.Prefix.Addr()) }, 500*time.Millisecond)
	return nil
}

// announce sends 3 gratuitous ARP, as long as this node holds the VIP: once
// released, they would send the clients back here instead of the new holder.
func (m *Manager) announce(send func() error, pause time.Duration) {
	for range 3 {
		m.mu.Lock()
		if !m.up {
			m.mu.Unlock()
			return
		}
		err := send() // under the lock: Down waits for it
		m.mu.Unlock()
		if err != nil {
			m.log.Warn("gratuitous ARP failed", "err", err)
			return
		}
		time.Sleep(pause)
	}
}

// Down removes the VIP. It always asks the kernel, even when this process
// did not add it: after a crash (network_mode host) the address stays on the
// host interface and must not survive on a node that is not primary.
func (m *Manager) Down() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remove()
}

// remove is Down (m.mu held). When the kernel refuses, m.up stays true.
func (m *Manager) remove() error {
	was := m.up
	m.want, m.up = false, false
	link, err := netlink.LinkByName(m.Interface)
	if err != nil {
		return nil // no interface, no address
	}
	del := m.addr()
	cur, lerr := m.existing(link)
	switch {
	case lerr == nil && cur == nil:
		return nil // not there: nothing to do
	case lerr == nil && !was && !m.leazoneAddr(cur):
		// Not added by this run, and not ours: the host's own address.
		m.log.Error("virtual IP not removed", "err", ErrHostAddress, "vip", m.Prefix, "interface", m.Interface)
		m.lastErr = ErrHostAddress.Error()
		return ErrHostAddress
	case lerr == nil:
		del.Label = cur.Label // the kernel only deletes a matching label
	}
	err = netlink.AddrDel(link, del)
	switch {
	case err == nil:
		m.lastErr = ""
		if was {
			m.log.Info("virtual IP removed", "vip", m.Prefix)
		} else {
			m.log.Warn("stale virtual IP removed (left by a previous run)", "vip", m.Prefix, "interface", m.Interface)
		}
	case errors.Is(err, syscall.EADDRNOTAVAIL), errors.Is(err, syscall.ESRCH), errors.Is(err, syscall.ENOENT):
		// Not there: nothing to do.
	case !was && errors.Is(err, syscall.EPERM):
		// No NET_ADMIN: this run cannot have added it.
		m.log.Warn("cannot check for a stale virtual IP: NET_ADMIN capability missing", "vip", m.Prefix)
	default:
		m.up = was
		return m.fail(err)
	}
	return nil
}

// fail keeps the error for Status; the same one is logged once (Ensure
// tries again all the time).
func (m *Manager) fail(err error) error {
	if msg := err.Error(); msg != m.lastErr {
		m.lastErr = msg
		m.log.Error("virtual IP", "err", err)
	}
	return err
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// gratuitousARP broadcasts "ip is at <our MAC>" on link.
func gratuitousARP(link netlink.Link, ip netip.Addr) error {
	mac := link.Attrs().HardwareAddr
	if len(mac) != 6 {
		return errors.New("pas d'adresse MAC sur l'interface")
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ARP)))
	if err != nil {
		return fmt.Errorf("socket ARP (NET_RAW manquante ?) : %w", err)
	}
	defer syscall.Close(fd)
	b := make([]byte, 42)
	copy(b[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(b[6:12], mac)
	binary.BigEndian.PutUint16(b[12:], syscall.ETH_P_ARP)
	binary.BigEndian.PutUint16(b[14:], 1)      // Ethernet
	binary.BigEndian.PutUint16(b[16:], 0x0800) // IPv4
	b[18], b[19] = 6, 4
	binary.BigEndian.PutUint16(b[20:], 1) // request (gratuitous)
	copy(b[22:28], mac)
	v4 := ip.As4()
	copy(b[28:32], v4[:])
	copy(b[38:42], v4[:]) // target IP = our IP, target MAC = zero
	sa := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ARP), Ifindex: link.Attrs().Index, Halen: 6}
	copy(sa.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	return syscall.Sendto(fd, b, 0, sa)
}
