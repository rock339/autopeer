package obs_test

import (
	"strings"
	"testing"

	"dn42-autopeer/internal/obs"
)

func TestCounterAndLabels(t *testing.T) {
	m := obs.New()
	m.GaugeFunc("dn42_jobs_total", "jobs", nil)

	m.Inc("dn42_apply_failures_total", "node", "sin1", "phase", "activate")
	m.Inc("dn42_apply_failures_total", "node", "sin1", "phase", "activate")
	m.Add("dn42_apply_failures_total", 3, "node", "fra1", "phase", "verify")

	if got := m.Value("dn42_apply_failures_total", "node", "sin1", "phase", "activate"); got != 2 {
		t.Fatalf("sin1 value = %v", got)
	}
	if got := m.Value("dn42_apply_failures_total", "node", "fra1", "phase", "verify"); got != 3 {
		t.Fatalf("fra1 value = %v", got)
	}

	scrape := m.Scrape()
	for _, want := range []string{
		`# TYPE dn42_apply_failures_total counter`,
		`dn42_apply_failures_total{node="fra1",phase="verify"} 3`,
		`dn42_apply_failures_total{node="sin1",phase="activate"} 2`,
	} {
		if !strings.Contains(scrape, want) {
			t.Fatalf("scrape missing %q:\n%s", want, scrape)
		}
	}
}

func TestGaugeAndFunc(t *testing.T) {
	m := obs.New()
	m.SetGauge("dn42_queue_depth", 2, "node", "sin1")
	m.GaugeFunc("dn42_registry_ready", "ready", func() []obs.Sample {
		return []obs.Sample{{Value: 1}}
	})

	scrape := m.Scrape()
	if !strings.Contains(scrape, `dn42_queue_depth{node="sin1"} 2`) {
		t.Fatalf("gauge missing:\n%s", scrape)
	}
	if !strings.Contains(scrape, "dn42_registry_ready 1") {
		t.Fatalf("gauge func missing:\n%s", scrape)
	}
	if !strings.Contains(scrape, "# HELP dn42_registry_ready ready") {
		t.Fatalf("help missing:\n%s", scrape)
	}
}

func TestEscaping(t *testing.T) {
	m := obs.New()
	m.SetGauge("dn42_test", 1, "node", `a"b\c`)

	scrape := m.Scrape()
	if !strings.Contains(scrape, `dn42_test{node="a\"b\\c"} 1`) {
		t.Fatalf("escaping wrong:\n%s", scrape)
	}
}

func TestNilMetrics(t *testing.T) {
	var m *obs.Metrics
	m.Inc("x")
	m.Add("x", 1)
	m.SetGauge("y", 1)
	m.GaugeFunc("z", "z", func() []obs.Sample { return nil })
	if got := m.Value("x"); got != 0 {
		t.Fatalf("value = %v", got)
	}
	if scrape := m.Scrape(); scrape != "" {
		t.Fatalf("scrape = %q", scrape)
	}
}

func TestScrapeIsStable(t *testing.T) {
	m := obs.New()
	m.Inc("b_total", "node", "one")
	m.Inc("a_total", "node", "two")
	m.Inc("a_total", "node", "one")

	first := m.Scrape()
	for index := 0; index < 3; index++ {
		if again := m.Scrape(); again != first {
			t.Fatalf("scrape changed:\n%s\n---\n%s", first, again)
		}
	}
}

func BenchmarkInc(b *testing.B) {
	m := obs.New()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		m.Inc("dn42_apply_failures_total", "node", "sin1", "phase", "activate")
	}
}
