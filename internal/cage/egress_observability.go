package cage

import (
	"container/list"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
)

// EgressDomainCategory is the coarse-grained privacy-preserving classification
// recorded for observed guest DNS lookups.
type EgressDomainCategory string

const (
	EgressCategoryCoreAPI   EgressDomainCategory = "core_api"
	EgressCategoryTelemetry EgressDomainCategory = "telemetry"
	EgressCategoryOther     EgressDomainCategory = "other"

	// EgressObservabilityMaxDomains bounds in-memory domain tracking so neither
	// host memory nor the GateClient 128 KiB response budget can grow unbounded.
	EgressObservabilityMaxDomains = 256
)

var protectedCoreDomainSuffixes = []string{
	"anthropic.com",
	"claude.ai",
	"claude.com",
}

type EgressCategoryTotals struct {
	Allowed uint64 `json:"allowed"`
	Blocked uint64 `json:"blocked"`
}

type EgressObservabilityTotals struct {
	CoreAPI   EgressCategoryTotals `json:"core_api"`
	Telemetry EgressCategoryTotals `json:"telemetry"`
	Other     EgressCategoryTotals `json:"other"`
	Allowed   uint64               `json:"allowed"`
	Blocked   uint64               `json:"blocked"`
	Evicted   uint64               `json:"evicted,omitempty"`
}

type EgressDomainStat struct {
	Domain       string               `json:"domain"`
	Category     EgressDomainCategory `json:"category"`
	AllowedCount uint64               `json:"allowed_count"`
	BlockedCount uint64               `json:"blocked_count"`
	LastSeenUnix int64                `json:"last_seen_unix"`
}

type EgressObservabilitySnapshot struct {
	RunID                    string                    `json:"run_id,omitempty"`
	Policy                   string                    `json:"policy,omitempty"`
	BlockThirdPartyTelemetry bool                      `json:"block_third_party_telemetry"`
	MaxDomains               int                       `json:"max_domains"`
	Totals                   EgressObservabilityTotals `json:"totals"`
	Domains                  []EgressDomainStat        `json:"domains"`
}

// NormalizeEgressDomain normalizes a DNS query name to lowercase ASCII (<=253
// bytes, trailing dots stripped). Inputs containing URL paths, whitespace,
// empty labels, or non-ASCII bytes are rejected so only pure hostnames are
// observed.
func NormalizeEgressDomain(domain string) (string, bool) {
	s := strings.TrimSpace(domain)
	s = strings.TrimRight(s, ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s))
	labelLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' {
			if labelLen == 0 || labelLen > 63 {
				return "", false
			}
			labelLen = 0
			b.WriteByte(c)
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return "", false
		}
		labelLen++
		if labelLen > 63 {
			return "", false
		}
		b.WriteByte(c)
	}
	if labelLen == 0 {
		return "", false
	}
	return b.String(), true
}

func isSyntheticEgressDomain(name string) bool {
	return name == "localhost" ||
		strings.HasSuffix(name, ".localhost") ||
		strings.HasSuffix(name, ".internal") ||
		strings.HasSuffix(name, ".local")
}

func matchesDomainSuffix(domain, suffix string) bool {
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func isProtectedCoreDomain(norm string) bool {
	for _, suffix := range protectedCoreDomainSuffixes {
		if matchesDomainSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

// ClassifyEgressDomain classifies a domain into core_api, telemetry, or other.
// Protected Anthropic/Claude core domains are always evaluated first.
func ClassifyEgressDomain(domain string) EgressDomainCategory {
	norm, ok := NormalizeEgressDomain(domain)
	if !ok {
		return EgressCategoryOther
	}
	if isProtectedCoreDomain(norm) {
		return EgressCategoryCoreAPI
	}
	for _, suffix := range managedproxy.ThirdPartyTelemetryDomainSuffixes() {
		if matchesDomainSuffix(norm, suffix) {
			return EgressCategoryTelemetry
		}
	}
	return EgressCategoryOther
}

// ShouldBlockTelemetryDomain reports whether domain is a pure third-party
// telemetry endpoint eligible for blocking when BlockThirdPartyTelemetry is
// enabled. Protected core business domains unconditionally return false.
func ShouldBlockTelemetryDomain(domain string) bool {
	norm, ok := NormalizeEgressDomain(domain)
	if !ok || isSyntheticEgressDomain(norm) {
		return false
	}
	if isProtectedCoreDomain(norm) {
		return false
	}
	return ClassifyEgressDomain(norm) == EgressCategoryTelemetry
}

type egressDomainEntry struct {
	stat    EgressDomainStat
	lastSeq uint64
}

// EgressObservability maintains a bounded, thread-safe, metadata-only summary
// of observed guest DNS domains (no TLS MITM, no paths, no payloads).
type EgressObservability struct {
	mu         sync.Mutex
	maxDomains int
	now        func() time.Time
	seq        uint64
	totals     EgressObservabilityTotals
	lru        *list.List
	byDomain   map[string]*list.Element
}

func NewEgressObservability() *EgressObservability {
	return &EgressObservability{
		maxDomains: EgressObservabilityMaxDomains,
		now:        time.Now,
		lru:        list.New(),
		byDomain:   make(map[string]*list.Element),
	}
}

// Record records a single allowed or blocked DNS observation for domain.
// Synthetic local names and invalid hostnames are ignored.
func (o *EgressObservability) Record(domain string, blocked bool) {
	if o == nil {
		return
	}
	norm, ok := NormalizeEgressDomain(domain)
	if !ok || isSyntheticEgressDomain(norm) {
		return
	}
	cat := ClassifyEgressDomain(norm)
	o.mu.Lock()
	defer o.mu.Unlock()

	if blocked {
		o.totals.Blocked++
	} else {
		o.totals.Allowed++
	}
	switch cat {
	case EgressCategoryCoreAPI:
		if blocked {
			o.totals.CoreAPI.Blocked++
		} else {
			o.totals.CoreAPI.Allowed++
		}
	case EgressCategoryTelemetry:
		if blocked {
			o.totals.Telemetry.Blocked++
		} else {
			o.totals.Telemetry.Allowed++
		}
	default:
		if blocked {
			o.totals.Other.Blocked++
		} else {
			o.totals.Other.Allowed++
		}
	}

	o.seq++
	nowUnix := o.now().Unix()
	if elem, exists := o.byDomain[norm]; exists {
		entry := elem.Value.(*egressDomainEntry)
		if blocked {
			entry.stat.BlockedCount++
		} else {
			entry.stat.AllowedCount++
		}
		entry.stat.LastSeenUnix = nowUnix
		entry.lastSeq = o.seq
		o.lru.MoveToFront(elem)
		return
	}

	if o.lru.Len() >= o.maxDomains {
		if back := o.lru.Back(); back != nil {
			evicted := back.Value.(*egressDomainEntry)
			delete(o.byDomain, evicted.stat.Domain)
			o.lru.Remove(back)
			o.totals.Evicted++
		}
	}

	entry := &egressDomainEntry{
		stat: EgressDomainStat{
			Domain:       norm,
			Category:     cat,
			LastSeenUnix: nowUnix,
		},
		lastSeq: o.seq,
	}
	if blocked {
		entry.stat.BlockedCount = 1
	} else {
		entry.stat.AllowedCount = 1
	}
	o.byDomain[norm] = o.lru.PushFront(entry)
}

// Snapshot returns a point-in-time read-only copy sorted by recency and hits.
func (o *EgressObservability) Snapshot() EgressObservabilitySnapshot {
	if o == nil {
		return EgressObservabilitySnapshot{
			MaxDomains: EgressObservabilityMaxDomains,
			Domains:    []EgressDomainStat{},
		}
	}
	o.mu.Lock()
	entries := make([]egressDomainEntry, 0, o.lru.Len())
	for elem := o.lru.Front(); elem != nil; elem = elem.Next() {
		entries = append(entries, *elem.Value.(*egressDomainEntry))
	}
	totals := o.totals
	maxDomains := o.maxDomains
	o.mu.Unlock()

	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.stat.LastSeenUnix != b.stat.LastSeenUnix {
			return a.stat.LastSeenUnix > b.stat.LastSeenUnix
		}
		hitsA := a.stat.AllowedCount + a.stat.BlockedCount
		hitsB := b.stat.AllowedCount + b.stat.BlockedCount
		if hitsA != hitsB {
			return hitsA > hitsB
		}
		if a.lastSeq != b.lastSeq {
			return a.lastSeq > b.lastSeq
		}
		return a.stat.Domain < b.stat.Domain
	})

	domains := make([]EgressDomainStat, len(entries))
	for i := range entries {
		domains[i] = entries[i].stat
	}
	return EgressObservabilitySnapshot{
		MaxDomains: maxDomains,
		Totals:     totals,
		Domains:    domains,
	}
}
