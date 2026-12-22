package probe

import (
	"net/netip"
	"sort"
	"strings"
)

// CanonicalName lower-cases a domain name and ensures a trailing dot.
func CanonicalName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if !strings.HasSuffix(n, ".") {
		n += "."
	}
	return n
}

// CanonicalData normalises record data so that equivalent spellings compare
// equal: IP addresses are parsed and re-printed (so "2001:DB8:0::1" equals
// "2001:db8::1"), and names are lower-cased with a trailing dot.
func CanonicalData(rrtype, data string) string {
	data = strings.TrimSpace(data)
	switch strings.ToUpper(rrtype) {
	case "A", "AAAA":
		if a, err := netip.ParseAddr(data); err == nil {
			return a.Unmap().String()
		}
	case "CNAME", "NS", "PTR":
		return CanonicalName(data)
	}
	return strings.Join(strings.Fields(data), " ")
}

// NormalizedKey identifies a record independent of TTL, case and spelling.
func NormalizedKey(r Record) string {
	return strings.ToUpper(r.Type) + " " + CanonicalName(r.Name) + " " + CanonicalData(r.Type, r.Data)
}

// NormalizeAnswers returns the answer section as a sorted, de-duplicated list
// of keys. TTLs are deliberately excluded: two resolvers returning the same
// data with different remaining TTLs are giving the same answer.
func NormalizeAnswers(rs []Record) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		k := NormalizedKey(r)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// RawOrder returns the answer keys in the order the resolver sent them.
func RawOrder(rs []Record) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = NormalizedKey(r)
	}
	return out
}

// EffectiveAnswers is what the observation tells a client, whatever way the
// resolver wrote it down: the records of the queried type at the end of the
// CNAME chain, sorted, de-duplicated and named after the queried name. Some
// home routers send the CNAME chain on a cache miss and, from their cache,
// only the final addresses under the queried name (seen on a home router,
// 21 Dec 2026); both must compare equal. For NXDOMAIN and NODATA the chain
// adds nothing to the outcome, so the result is empty.
//
// Anything that is not a plain chain (a loop, two targets for one name, an
// unconnected or unexpected record, a chain without data) falls back to
// NormalizeAnswers, so odd answers still show up as different.
func EffectiveAnswers(o Result) []string {
	full := NormalizeAnswers(o.Answers)
	typ := strings.ToUpper(o.QType)
	if typ == "CNAME" || typ == "ANY" {
		return full
	}
	target := map[string]string{}
	for _, r := range o.Answers {
		if !strings.EqualFold(r.Type, "CNAME") {
			continue
		}
		owner, to := CanonicalName(r.Name), CanonicalName(r.Data)
		if t, dup := target[owner]; dup && t != to {
			return full
		}
		target[owner] = to
	}
	qname := CanonicalName(o.QName)
	end, hops := qname, 0
	for hops < len(target) {
		to, ok := target[end]
		if !ok {
			return full // a CNAME that the chain never reaches
		}
		end = to
		hops++
	}
	if _, more := target[end]; more {
		return full // loop
	}
	var data []Record
	for _, r := range o.Answers {
		if strings.EqualFold(r.Type, "CNAME") {
			continue
		}
		if !strings.EqualFold(r.Type, typ) || CanonicalName(r.Name) != end {
			return full
		}
		r.Name = qname
		data = append(data, r)
	}
	if len(data) == 0 && o.Outcome == OutcomeAnswer {
		return full
	}
	return NormalizeAnswers(data)
}

// Addresses returns the canonical A/AAAA data in the answer section, sorted.
func Addresses(rs []Record) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rs {
		t := strings.ToUpper(r.Type)
		if t != "A" && t != "AAAA" {
			continue
		}
		d := CanonicalData(t, r.Data)
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// GlibcVisible returns the address records of qtype that a parser like
// glibc's getanswer_r would accept: it walks the answer section in order,
// starting with qname as the expected owner, follows a CNAME only when its
// owner is the expected name, and ignores records owned by any other name.
// With the CNAME placed after its target's records (as 1.1.1.1 did on
// 8 Jan 2026), those records are skipped and the answer looks empty.
func GlibcVisible(qname, qtype string, rs []Record) []string {
	expected := CanonicalName(qname)
	var out []string
	for _, r := range rs {
		t := strings.ToUpper(r.Type)
		owner := CanonicalName(r.Name)
		switch {
		case t == "CNAME" && owner == expected:
			expected = CanonicalName(r.Data)
		case strings.EqualFold(t, qtype) && owner == expected:
			out = append(out, CanonicalData(t, r.Data))
		}
	}
	return out
}

// CNAMEOrderRisk reports whether the answer section holds records of qtype
// that an order-sensitive client (glibc getaddrinfo, some embedded stubs)
// would not see because a CNAME comes after them. Order-insensitive clients
// (systemd-resolved, Go, dnsrel) still find them.
func CNAMEOrderRisk(qname, qtype string, rs []Record) bool {
	total := 0
	hasCNAME := false
	for _, r := range rs {
		if strings.EqualFold(r.Type, qtype) {
			total++
		}
		if strings.EqualFold(r.Type, "CNAME") {
			hasCNAME = true
		}
	}
	return hasCNAME && len(GlibcVisible(qname, qtype, rs)) < total
}
