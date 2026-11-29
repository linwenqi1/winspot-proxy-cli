package dns

import (
	"container/list"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type fakeIPEntry struct {
	domain string
	ip     netip.Addr
}

type fakeIPDiskRecord struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
}

type fakeIPDiskFile struct {
	CIDR    string             `json:"cidr"`
	SavedAt time.Time          `json:"saved_at"`
	Entries []fakeIPDiskRecord `json:"entries"` // ordered from most-recent to least-recent
}

// FakeIPPool manages a bidirectional LRU mapping between domain names and synthetic
// IPv4 addresses within a configured CIDR (default 198.19.0.0/16).
// Supports optional JSON persistence so mappings survive restarts without breaking
// cached DNS entries on hotspot devices.
type FakeIPPool struct {
	prefix    netip.Prefix
	first     uint32
	last      uint32
	cachePath string

	mu         sync.Mutex
	next       uint32
	lru        *list.List
	byDomain   map[string]*list.Element
	byIP       map[netip.Addr]*list.Element
	dirty      bool
	saveTimer  *time.Timer
	closed     bool
}

// NewFakeIPPool creates a Fake-IP allocator over an IPv4 CIDR prefix.
// Skips network (.0), gateway (.1), and broadcast (.255) addresses.
func NewFakeIPPool(prefix netip.Prefix) (*FakeIPPool, error) {
	return NewFakeIPPoolWithCache(prefix, "")
}

// NewFakeIPPoolWithCache creates a Fake-IP pool and loads any persisted mappings from cachePath.
func NewFakeIPPoolWithCache(prefix netip.Prefix, cachePath string) (*FakeIPPool, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("fakeip: 需要合法的 IPv4 CIDR，收到 %v", prefix)
	}
	masked := prefix.Masked()
	startBytes := masked.Addr().As4()
	startU32 := binary.BigEndian.Uint32(startBytes[:])
	hostMask := uint32(0xffffffff) >> uint(masked.Bits())
	endU32 := startU32 | hostMask

	if endU32-startU32 < 3 {
		return nil, fmt.Errorf("fakeip: 网段 %s 可用地址不足", masked)
	}

	first := startU32 + 2
	last := endU32 - 1

	pool := &FakeIPPool{
		prefix:    masked,
		first:     first,
		last:      last,
		cachePath: strings.TrimSpace(cachePath),
		next:      first,
		lru:       list.New(),
		byDomain:  make(map[string]*list.Element, 1024),
		byIP:      make(map[netip.Addr]*list.Element, 1024),
	}

	if pool.cachePath != "" {
		_ = pool.loadFromDisk()
	}

	return pool, nil
}

// IsFakeIP reports whether ip falls within this pool's CIDR range (lock-free).
func (p *FakeIPPool) IsFakeIP(ip netip.Addr) bool {
	return p.prefix.Contains(ip.Unmap())
}

// Allocate returns an existing or newly allocated Fake-IP for domain.
func (p *FakeIPPool) Allocate(domain string) (netip.Addr, error) {
	norm := normalizeDomain(domain)
	if norm == "" {
		return netip.Addr{}, fmt.Errorf("fakeip: 域名为空")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if elem, ok := p.byDomain[norm]; ok {
		p.lru.MoveToFront(elem)
		return elem.Value.(*fakeIPEntry).ip, nil
	}

	// Advance next past reserved host suffixes (.0/.255) and any IPs already restored from cache.
	for p.next <= p.last {
		if p.next&0xff == 0 || p.next&0xff == 0xff {
			p.next++
			continue
		}
		candidate := u32ToIPv4(p.next)
		p.next++
		if _, used := p.byIP[candidate]; used {
			continue
		}
		entry := &fakeIPEntry{domain: norm, ip: candidate}
		elem := p.lru.PushFront(entry)
		p.byDomain[norm] = elem
		p.byIP[candidate] = elem
		p.markDirtyLocked()
		return candidate, nil
	}

	// Pool full: evict least-recently-used entry and reuse its IP.
	oldest := p.lru.Back()
	if oldest == nil {
		return netip.Addr{}, fmt.Errorf("fakeip: 地址池内部状态异常")
	}
	oldEntry := oldest.Value.(*fakeIPEntry)
	delete(p.byDomain, oldEntry.domain)

	oldEntry.domain = norm
	p.byDomain[norm] = oldest
	p.lru.MoveToFront(oldest)
	p.markDirtyLocked()
	return oldEntry.ip, nil
}

// Lookup resolves a Fake-IP back to its domain name and refreshes its LRU recency.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	uip := ip.Unmap()
	if !p.prefix.Contains(uip) {
		return "", false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	elem, ok := p.byIP[uip]
	if !ok {
		return "", false
	}
	p.lru.MoveToFront(elem)
	return elem.Value.(*fakeIPEntry).domain, true
}

// Len returns the number of currently allocated Fake-IP mappings.
func (p *FakeIPPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lru.Len()
}

// Save immediately flushes the current Fake-IP table to cachePath if configured.
func (p *FakeIPPool) Save() error {
	if p.cachePath == "" {
		return nil
	}

	p.mu.Lock()
	if p.saveTimer != nil {
		p.saveTimer.Stop()
		p.saveTimer = nil
	}
	records := make([]fakeIPDiskRecord, 0, p.lru.Len())
	for e := p.lru.Front(); e != nil; e = e.Next() {
		ent := e.Value.(*fakeIPEntry)
		records = append(records, fakeIPDiskRecord{
			Domain: ent.domain,
			IP:     ent.ip.String(),
		})
	}
	p.dirty = false
	prefixStr := p.prefix.String()
	path := p.cachePath
	p.mu.Unlock()

	payload := fakeIPDiskFile{
		CIDR:    prefixStr,
		SavedAt: time.Now(),
		Entries: records,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// Close stops any pending debounced save timer and flushes the latest mappings to disk.
func (p *FakeIPPool) Close() error {
	p.mu.Lock()
	p.closed = true
	if p.saveTimer != nil {
		p.saveTimer.Stop()
		p.saveTimer = nil
	}
	p.mu.Unlock()
	return p.Save()
}

func (p *FakeIPPool) markDirtyLocked() {
	if p.cachePath == "" || p.closed {
		return
	}
	p.dirty = true
	if p.saveTimer == nil {
		p.saveTimer = time.AfterFunc(2*time.Second, func() {
			p.mu.Lock()
			p.saveTimer = nil
			shouldSave := p.dirty && !p.closed
			p.mu.Unlock()
			if shouldSave {
				_ = p.Save()
			}
		})
	}
}

func (p *FakeIPPool) loadFromDisk() error {
	data, err := os.ReadFile(p.cachePath)
	if err != nil {
		return err
	}
	var file fakeIPDiskFile
	if err := json.Unmarshal(data, &file); err != nil {
		return err
	}
	if file.CIDR != "" && file.CIDR != p.prefix.String() {
		return nil
	}

	// Entries are stored MRU -> LRU, so PushBack preserves exact LRU order.
	var maxLoaded uint32
	for _, rec := range file.Entries {
		norm := normalizeDomain(rec.Domain)
		if norm == "" {
			continue
		}
		ip, err := netip.ParseAddr(rec.IP)
		if err != nil || !ip.Is4() || !p.prefix.Contains(ip) {
			continue
		}
		u32 := ipv4ToU32(ip)
		if u32 < p.first || u32 > p.last || u32&0xff == 0 || u32&0xff == 0xff {
			continue
		}
		if _, dupDomain := p.byDomain[norm]; dupDomain {
			continue
		}
		if _, dupIP := p.byIP[ip]; dupIP {
			continue
		}
		entry := &fakeIPEntry{domain: norm, ip: ip}
		elem := p.lru.PushBack(entry)
		p.byDomain[norm] = elem
		p.byIP[ip] = elem
		if u32 > maxLoaded {
			maxLoaded = u32
		}
	}
	if maxLoaded >= p.next && maxLoaded < p.last {
		p.next = maxLoaded + 1
	}
	return nil
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(d)
	d = strings.TrimSuffix(d, ".")
	return strings.ToLower(d)
}

func u32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func ipv4ToU32(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}
