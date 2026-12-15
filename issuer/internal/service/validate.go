package service

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var (
	tenantIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	endpointIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

func validTenantID(s string) *apiErr {
	if !tenantIDRe.MatchString(s) {
		return bad("invalid_tenant_id", "tenant id must match "+tenantIDRe.String())
	}
	return nil
}

func validEndpointList(l []string) *apiErr {
	if len(l) > 256 {
		return bad("invalid_endpoints", "at most 256 endpoints")
	}
	seen := map[string]bool{}
	for _, e := range l {
		if !endpointIDRe.MatchString(e) {
			return bad("invalid_endpoints", "endpoint ids must match "+endpointIDRe.String())
		}
		if seen[e] {
			return bad("invalid_endpoints", "duplicate endpoint id "+e)
		}
		seen[e] = true
	}
	return nil
}

func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}

// parseCIDRs validates and canonicalises source CIDRs (bare addresses become /32 or /128).
func parseCIDRs(in []string) ([]string, *apiErr) {
	if len(in) > 32 {
		return nil, bad("invalid_source_cidrs", "at most 32 source CIDRs")
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, bad("invalid_source_cidrs", "not a CIDR or address: "+s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked().String())
	}
	return out, nil
}

func parseRFC3339(s string) (time.Time, *apiErr) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, bad("invalid_time", "use RFC 3339, for example 2026-12-31T00:00:00Z")
	}
	return t.UTC(), nil
}
