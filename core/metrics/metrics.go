package metrics

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// MaxSeriesPerMetricType caps the number of distinct label combinations
// per metric type (counters, gauges) to prevent an attacker from inflating
// cardinality with user-controlled labels (e.g. paths, user-agents) and
// exhausting memory. Series beyond the cap are dropped and counted via
// the "metrics_dropped_series_total" counter.
const MaxSeriesPerMetricType = 10000

// Registry holds all metrics for Prometheus exposition.
type Registry struct {
	counters      sync.Map // name+labels -> *Counter
	gauges        sync.Map // name+labels -> *Gauge
	histograms    sync.Map // name -> *Histogram
	counterCount  int64
	gaugeCount    int64
	droppedSeries uint64 // counter of attempts rejected due to cardinality cap
}

// Global registry
var Default = &Registry{}

// DroppedSeries returns the number of times a series was rejected due to
// cardinality overflow. Useful for monitoring if the cap is hit in prod.
func (r *Registry) DroppedSeries() uint64 {
	return atomic.LoadUint64(&r.droppedSeries)
}

// Counter is a monotonically increasing counter.
type Counter struct {
	value uint64
}

func (c *Counter) Inc()         { atomic.AddUint64(&c.value, 1) }
func (c *Counter) Add(n uint64) { atomic.AddUint64(&c.value, n) }
func (c *Counter) Get() uint64  { return atomic.LoadUint64(&c.value) }

// Gauge is a value that can go up and down.
type Gauge struct {
	value int64
}

func (g *Gauge) Inc()        { atomic.AddInt64(&g.value, 1) }
func (g *Gauge) Dec()        { atomic.AddInt64(&g.value, -1) }
func (g *Gauge) Set(v int64) { atomic.StoreInt64(&g.value, v) }
func (g *Gauge) Get() int64  { return atomic.LoadInt64(&g.value) }

// Histogram tracks value distributions in fixed cumulative buckets without locks.
type Histogram struct {
	buckets []float64
	counts  []atomic.Uint64
	sumBits atomic.Uint64
	count   atomic.Uint64
}

func NewHistogram(buckets []float64) *Histogram {
	b := append([]float64(nil), buckets...)
	sort.Float64s(b)
	return &Histogram{
		buckets: b,
		counts:  make([]atomic.Uint64, len(b)),
	}
}

// Count returns the total number of observations recorded.
func (h *Histogram) Count() uint64 {
	return h.count.Load()
}

// Sum returns the sum of all observed values.
func (h *Histogram) Sum() float64 {
	return math.Float64frombits(h.sumBits.Load())
}

func (h *Histogram) Observe(v float64) {
	if math.IsNaN(v) {
		return
	}
	for {
		oldBits := h.sumBits.Load()
		newBits := math.Float64bits(math.Float64frombits(oldBits) + v)
		if h.sumBits.CompareAndSwap(oldBits, newBits) {
			break
		}
	}
	// Increment total count first and cumulative buckets from largest to smallest
	// so a lock-free scrape reading buckets[0..n-1] then count always sees
	// monotonically non-decreasing cumulative counts (counts[0] <= ... <= count).
	h.count.Add(1)
	for i := len(h.buckets) - 1; i >= 0 && v <= h.buckets[i]; i-- {
		h.counts[i].Add(1)
	}
}

// overflow sinks shared by all label combinations rejected due to the
// cardinality cap. Increments still happen so traffic isn't lost, but no
// new series is created in the registry.
var (
	overflowCounter = &Counter{}
	overflowGauge   = &Gauge{}
)

// GetCounter returns or creates a counter with the given name and labels.
// If creating a new series would exceed MaxSeriesPerMetricType, a shared
// overflow counter is returned and droppedSeries is incremented.
func (r *Registry) GetCounter(name string, labels map[string]string) *Counter {
	key := metricKey(name, labels)
	if v, ok := r.counters.Load(key); ok {
		return v.(*Counter)
	}
	if atomic.LoadInt64(&r.counterCount) >= MaxSeriesPerMetricType {
		atomic.AddUint64(&r.droppedSeries, 1)
		return overflowCounter
	}
	c := &Counter{}
	actual, loaded := r.counters.LoadOrStore(key, c)
	if !loaded {
		atomic.AddInt64(&r.counterCount, 1)
	}
	return actual.(*Counter)
}

// GetGauge returns or creates a gauge with the given name and labels.
// If creating a new series would exceed MaxSeriesPerMetricType, a shared
// overflow gauge is returned and droppedSeries is incremented.
func (r *Registry) GetGauge(name string, labels map[string]string) *Gauge {
	key := metricKey(name, labels)
	if v, ok := r.gauges.Load(key); ok {
		return v.(*Gauge)
	}
	if atomic.LoadInt64(&r.gaugeCount) >= MaxSeriesPerMetricType {
		atomic.AddUint64(&r.droppedSeries, 1)
		return overflowGauge
	}
	g := &Gauge{}
	actual, loaded := r.gauges.LoadOrStore(key, g)
	if !loaded {
		atomic.AddInt64(&r.gaugeCount, 1)
	}
	return actual.(*Gauge)
}

// GetHistogram returns or creates a histogram.
func (r *Registry) GetHistogram(name string) *Histogram {
	if v, ok := r.histograms.Load(name); ok {
		return v.(*Histogram)
	}
	h := NewHistogram([]float64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 10000})
	actual, _ := r.histograms.LoadOrStore(name, h)
	return actual.(*Histogram)
}

// Handler returns an http.Handler that exposes metrics in Prometheus text format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var sb strings.Builder

		// Counters
		r.counters.Range(func(key, value interface{}) bool {
			k := key.(string)
			c := value.(*Counter)
			name, labels := parseKey(k)
			if labels != "" {
				fmt.Fprintf(&sb, "%s{%s} %d\n", name, labels, c.Get())
			} else {
				fmt.Fprintf(&sb, "%s %d\n", name, c.Get())
			}
			return true
		})

		// Gauges
		r.gauges.Range(func(key, value interface{}) bool {
			k := key.(string)
			g := value.(*Gauge)
			name, labels := parseKey(k)
			if labels != "" {
				fmt.Fprintf(&sb, "%s{%s} %d\n", name, labels, g.Get())
			} else {
				fmt.Fprintf(&sb, "%s %d\n", name, g.Get())
			}
			return true
		})

		// Histograms
		r.histograms.Range(func(key, value interface{}) bool {
			name := key.(string)
			h := value.(*Histogram)
			for i, b := range h.buckets {
				fmt.Fprintf(&sb, "%s_bucket{le=\"%s\"} %d\n", name, strconv.FormatFloat(b, 'f', -1, 64), h.counts[i].Load())
			}
			total := h.count.Load()
			fmt.Fprintf(&sb, "%s_bucket{le=\"+Inf\"} %d\n", name, total)
			fmt.Fprintf(&sb, "%s_sum %f\n", name, h.Sum())
			fmt.Fprintf(&sb, "%s_count %d\n", name, total)
			return true
		})

		if dropped := r.DroppedSeries(); dropped > 0 {
			fmt.Fprintf(&sb, "nvelox_metrics_dropped_series_total %d\n", dropped)
		}

		w.Write([]byte(sb.String()))
	})
}

// escapeLabelValue escapes \, ", and \n per the Prometheus text exposition format.
func escapeLabelValue(v string) string {
	if !strings.ContainsAny(v, "\\\"\n") {
		return v
	}
	var sb strings.Builder
	sb.Grow(len(v) + 4)
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '\n':
			sb.WriteString(`\n`)
		default:
			sb.WriteByte(v[i])
		}
	}
	return sb.String()
}

func metricKey(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name + "|"
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString(name)
	sb.WriteByte('|')
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(k)
		sb.WriteString(`="`)
		sb.WriteString(escapeLabelValue(labels[k]))
		sb.WriteByte('"')
	}
	return sb.String()
}

func parseKey(key string) (string, string) {
	idx := strings.Index(key, "|")
	if idx == -1 {
		return key, ""
	}
	return key[:idx], key[idx+1:]
}
