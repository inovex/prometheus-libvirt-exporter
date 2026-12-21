package exporter

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Metadata is read from the same domain XML as the info metrics. Adding a
// source here does not require changes in the individual stats collectors.
var domainLabelValues = map[string]func(*domainMeta) string{
	"domain":          func(d *domainMeta) string { return d.domainName },
	"os_type":         func(d *domainMeta) string { return d.libvirtSchema.OSMetadata.Type.Value },
	"os_type_arch":    func(d *domainMeta) string { return d.libvirtSchema.OSMetadata.Type.Arch },
	"os_type_machine": func(d *domainMeta) string { return d.libvirtSchema.OSMetadata.Type.Machine },
	"instance_name":   func(d *domainMeta) string { return d.libvirtSchema.Metadata.NovaInstance.Name },
	"instance_id":     func(d *domainMeta) string { return d.libvirtSchema.UUID },
	"flavor_name":     func(d *domainMeta) string { return d.libvirtSchema.Metadata.NovaInstance.Flavor.FlavorName },
	"user_name":       func(d *domainMeta) string { return d.libvirtSchema.Metadata.NovaInstance.Owner.User.UserName },
	"user_id":         func(d *domainMeta) string { return d.libvirtSchema.Metadata.NovaInstance.Owner.User.UserId },
	"project_name":    func(d *domainMeta) string { return d.libvirtSchema.Metadata.NovaInstance.Owner.Project.ProjectName },
	"project_id":      func(d *domainMeta) string { return d.libvirtSchema.Metadata.NovaInstance.Owner.Project.ProjectId },
}

// Domain descriptors are declared once at package initialization. Each
// exporter builds its own immutable descriptors before registration.
type domainDesc int

type domainMetricSpec struct {
	name, help string
	labels     []string
	constants  prometheus.Labels
}

var domainSpecs []domainMetricSpec

var defaultDomainMetrics = sync.OnceValue(func() *domainMetrics { return buildDomainMetrics([]string{"domain"}) })

func newDomainDesc(name, help string, labels []string, constants prometheus.Labels) domainDesc {
	id := domainDesc(len(domainSpecs))
	domainSpecs = append(domainSpecs, domainMetricSpec{name, help, labels, constants})
	return id
}

type domainMetrics struct {
	labels []string
	descs  []*prometheus.Desc
	names  [][]string
}

func newDomainMetrics(extra []string) (*domainMetrics, error) {
	if len(extra) == 0 {
		return defaultDomainMetrics(), nil
	}
	labels := []string{"domain"}
	for _, raw := range extra {
		name := strings.TrimSpace(raw)
		if _, ok := domainLabelValues[name]; !ok {
			return nil, fmt.Errorf("unknown domain label %q", name)
		}
		if slices.Contains(labels, name) {
			return nil, fmt.Errorf("duplicate domain label %q", name)
		}
		labels = append(labels, name)
	}
	return buildDomainMetrics(labels), nil
}

func buildDomainMetrics(labels []string) *domainMetrics {
	m := &domainMetrics{labels: labels}
	for _, spec := range domainSpecs {
		// Stats collectors append their device, state or vCPU labels after
		// the common prefix. Info metrics may already have selected labels.
		names := slices.Clone(m.labels)
		for _, name := range spec.labels {
			if !slices.Contains(m.labels, name) {
				names = append(names, name)
			}
		}
		m.names = append(m.names, names)
		m.descs = append(m.descs, prometheus.NewDesc(spec.name, spec.help, names, spec.constants))
	}
	return m
}

func (d *domainMeta) labelValues(names []string) []string {
	values := make([]string, len(names))
	for i, name := range names {
		values[i] = domainLabelValues[name](d)
	}
	return values
}

func (d *domainMeta) metric(id domainDesc, kind prometheus.ValueType, value float64, labels ...string) prometheus.Metric {
	return prometheus.MustNewConstMetric(d.metrics.descs[id], kind, value, labels...)
}

func (d *domainMeta) collectInfo(ch chan<- prometheus.Metric) {
	for _, id := range []domainDesc{libvirtDomainInfoDesc, libvirtDomainOpenstackInfoDesc} {
		ch <- d.metric(id, prometheus.GaugeValue, 1, d.labelValues(d.metrics.names[id])...)
	}
}
