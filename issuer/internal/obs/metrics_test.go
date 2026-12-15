package obs_test

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/expfmt"

	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
)

func scrape(t *testing.T, m *obs.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	b, _ := io.ReadAll(rec.Body)
	return string(b)
}

func TestExpositionIsValidAndHasRequiredMetrics(t *testing.T) {
	m := obs.NewMetrics("test")
	m.RegisterPool(func() obs.PoolStat { return obs.PoolStat{Max: 20} })
	m.Request("sign", 200, time.Millisecond)
	m.Request("sign", 0, 0)
	m.Up(true)
	m.Signed(time.Millisecond, nil)
	m.Keys(map[keyring.State]int{keyring.Active: 1, keyring.Next: 1}, 2)
	m.SetSchemaVersion(2)
	body := scrape(t, m)
	var p expfmt.TextParser
	if _, err := p.TextToMetricFamilies(strings.NewReader(body)); err != nil {
		t.Fatalf("invalid exposition: %v", err)
	}
	for _, name := range []string{"issuer_tokens_issued_total", "issuer_tokens_denied_total", "issuer_sign_duration_seconds",
		"issuer_openbao_up", "issuer_openbao_requests_total", "issuer_keys", "issuer_jwks_keys", "issuer_enrollments_total",
		"issuer_audit_write_failures_total", "issuer_event_drops_total", "issuer_db_pool_max_conns", "issuer_schema_version",
		"issuer_build_info", "go_goroutines", "process_cpu_seconds_total"} {
		if !strings.Contains(body, name) {
			t.Errorf("missing metric %s", name)
		}
	}
	if !strings.Contains(body, `issuer_keys{state="active"} 1`) || !strings.Contains(body, `issuer_jwks_keys 2`) {
		t.Error("key gauges not set")
	}
}

// No label may carry an agent, token, tenant or endpoint identifier: the label names in use are a fixed small set.
func TestLabelNamesAreFixed(t *testing.T) {
	m := obs.NewMetrics("test")
	mfs, err := m.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"reason": true, "result": true, "op": true, "code": true, "state": true, "version": true, "go_version": true,
		"quantile": true, "le": true}
	for _, mf := range mfs {
		for _, mm := range mf.Metric {
			for _, l := range mm.Label {
				if !allowed[l.GetName()] {
					t.Errorf("%s has unexpected label %q", mf.GetName(), l.GetName())
				}
			}
		}
	}
}
