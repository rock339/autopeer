// Package obs provides a tiny dependency-free metrics registry that speaks
// the Prometheus text exposition format.
package obs

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Sample is one labelled value returned by a GaugeFunc.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// GaugeFunc computes labelled gauges at scrape time (for example queue depth
// per node, which changes without going through this registry).
type GaugeFunc func() []Sample

type series struct {
	name   string
	labels map[string]string
	value  float64
}

// Metrics holds counters and gauges. A nil *Metrics is safe to use: every
// method becomes a no-op, so callers never need nil checks.
type Metrics struct {
	mu       sync.RWMutex
	counters map[string]*series
	gauges   map[string]*series
	funcs    map[string]GaugeFunc
	types    map[string]string
	helps    map[string]string
}

// New returns an empty registry.
func New() *Metrics {
	return &Metrics{
		counters: make(map[string]*series),
		gauges:   make(map[string]*series),
		funcs:    make(map[string]GaugeFunc),
		types:    make(map[string]string),
		helps:    make(map[string]string),
	}
}

// Inc adds one to a counter. Labels are alternating key/value strings.
func (m *Metrics) Inc(name string, labels ...string) {
	m.Add(name, 1, labels...)
}

// Add adds delta to a counter.
func (m *Metrics) Add(name string, delta float64, labels ...string) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	key := seriesKey(name, labels)
	item, ok := m.counters[key]
	if !ok {
		item = &series{name: name, labels: labelMap(labels)}
		m.counters[key] = item
		m.types[name] = "counter"
	}
	item.value += delta
}

// SetGauge sets a labelled gauge value.
func (m *Metrics) SetGauge(name string, value float64, labels ...string) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	key := seriesKey(name, labels)
	m.gauges[key] = &series{name: name, labels: labelMap(labels), value: value}
	m.types[name] = "gauge"
}

// GaugeFunc registers a callback evaluated on every scrape.
func (m *Metrics) GaugeFunc(name, help string, fn GaugeFunc) {
	if m == nil || fn == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.funcs[name] = fn
	m.types[name] = "gauge"
	m.helps[name] = help
}

// Value returns the current value of one series (used by tests).
func (m *Metrics) Value(name string, labels ...string) float64 {
	if m == nil {
		return 0
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	key := seriesKey(name, labels)
	if item, ok := m.counters[key]; ok {
		return item.value
	}
	if item, ok := m.gauges[key]; ok {
		return item.value
	}
	return 0
}

// Scrape renders every series in the Prometheus text format, sorted so the
// output is stable across calls.
func (m *Metrics) Scrape() string {
	if m == nil {
		return ""
	}

	m.mu.RLock()
	counters := make([]*series, 0, len(m.counters))
	for _, item := range m.counters {
		counters = append(counters, item)
	}
	gauges := make([]*series, 0, len(m.gauges))
	for _, item := range m.gauges {
		gauges = append(gauges, item)
	}
	funcs := make(map[string]GaugeFunc, len(m.funcs))
	for name, fn := range m.funcs {
		funcs[name] = fn
	}
	types := make(map[string]string, len(m.types))
	for name, kind := range m.types {
		types[name] = kind
	}
	helps := make(map[string]string, len(m.helps))
	for name, help := range m.helps {
		helps[name] = help
	}
	m.mu.RUnlock()

	collected := make([]*series, 0, len(counters)+len(gauges))
	collected = append(collected, counters...)
	collected = append(collected, gauges...)
	for name, fn := range funcs {
		for _, sample := range fn() {
			collected = append(collected, &series{name: name, labels: sample.Labels, value: sample.Value})
		}
	}

	sort.Slice(collected, func(a, b int) bool {
		if collected[a].name != collected[b].name {
			return collected[a].name < collected[b].name
		}
		return labelString(collected[a].labels) < labelString(collected[b].labels)
	})

	var builder strings.Builder
	lastName := ""
	for _, item := range collected {
		if item.name != lastName {
			if help := helps[item.name]; help != "" {
				fmt.Fprintf(&builder, "# HELP %s %s\n", item.name, help)
			}
			if kind := types[item.name]; kind != "" {
				fmt.Fprintf(&builder, "# TYPE %s %s\n", item.name, kind)
			}
			lastName = item.name
		}
		builder.WriteString(item.name)
		if len(item.labels) > 0 {
			builder.WriteString("{" + labelString(item.labels) + "}")
		}
		builder.WriteString(" ")
		builder.WriteString(strconv.FormatFloat(item.value, 'g', -1, 64))
		builder.WriteByte('\n')
	}
	return builder.String()
}

// Handler serves the scrape output.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(m.Scrape()))
	})
}

func seriesKey(name string, labels []string) string {
	return name + "\x00" + labelString(labelMap(labels))
}

func labelMap(labels []string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	result := make(map[string]string, len(labels)/2)
	for index := 0; index+1 < len(labels); index += 2 {
		result[labels[index]] = labels[index+1]
	}
	return result
}

func labelString(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, key, escapeLabel(labels[key])))
	}
	return strings.Join(parts, ",")
}

func escapeLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return strings.ReplaceAll(value, `"`, `\"`)
}
