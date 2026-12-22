package exporter

import (
	"encoding/xml"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/digitalocean/go-libvirt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

func TestInvalidDomainLabels(t *testing.T) {
	for _, names := range [][]string{{"unknown"}, {""}, {"domain"}, {"target_device"}, {"project_id", " project_id "}} {
		_, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1, names...)
		require.ErrorContains(t, err, "domain label", "%v", names)
	}
}

type hostTestSource struct {
	hostname string
	err      error
	calls    int
}

func (s *hostTestSource) ConnectGetHostname() (string, error) {
	s.calls++
	return s.hostname, s.err
}

func (*hostTestSource) ConnectListAllDomains(int32, libvirt.ConnectListAllDomainsFlags) ([]libvirt.Domain, uint32, error) {
	return []libvirt.Domain{{Name: "vm1"}, {Name: "vm2"}}, 2, nil
}

func (*hostTestSource) DomainGetXMLDesc(libvirt.Domain, libvirt.DomainXMLFlags) (string, error) {
	return `<domain><metadata><instance><name>guest</name></instance></metadata></domain>`, nil
}

func TestComputeHostname(t *testing.T) {
	e, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1)
	require.NoError(t, err)
	for _, tc := range []struct {
		host, want string
		err        error
	}{
		{"compute-04.cloud.example.org", "compute-04", nil},
		{"compute-05", "compute-05", nil},
		{"", "", errors.New("hostname unavailable")},
	} {
		source := &hostTestSource{hostname: tc.host, err: tc.err}
		domains, err := e.metrics.domainsFromLibvirt(source, slog.Default())
		require.NoError(t, err)
		require.Len(t, domains, 2)
		require.Equal(t, 1, source.calls)
		for _, d := range domains {
			for name, labels := range gatherDomainLabels(t, e, d) {
				if name == "libvirt_domain_openstack_info" {
					require.Contains(t, labels, "hostname")
					require.Equal(t, tc.want, labels["hostname"])
					require.Equal(t, "guest", labels["instance_name"])
				} else {
					require.NotContains(t, labels, "hostname", name)
				}
			}
		}
	}
}

func TestProjectIDIsOptIn(t *testing.T) {
	plain, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1)
	require.NoError(t, err)
	enabled, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1, "project_id")
	require.NoError(t, err)

	// The original descriptor declarations are the default label contract.
	for id, spec := range domainSpecs {
		require.Equal(t, spec.labels, plain.metrics.names[id], spec.name)
		want := spec.labels
		if domainDesc(id) != libvirtDomainOpenstackInfoDesc {
			want = append([]string{"project_id"}, spec.labels...)
		}
		require.ElementsMatch(t, want, enabled.metrics.names[id], spec.name)
	}

	// Nova metadata alone must not opt a VM in to additional labels.
	d := domainMeta{domainName: "vm", metrics: plain.metrics}
	d.libvirtSchema.Metadata.NovaInstance.Owner.Project.ProjectId = "tenant-a"
	before := gatherDomainLabels(t, plain, d)
	require.Equal(t, "tenant-a", before["libvirt_domain_openstack_info"]["project_id"])
	d.metrics = enabled.metrics
	after := gatherDomainLabels(t, enabled, d)
	for name, labels := range before {
		if name != "libvirt_domain_openstack_info" {
			require.NotContains(t, labels, "project_id", name)
			labels["project_id"] = "tenant-a"
		}
		require.Equal(t, labels, after[name], name)
	}
}

func TestDomainLabels(t *testing.T) {
	e, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1, "project_id", "os_type_arch")
	require.NoError(t, err)
	d := domainMeta{domainName: "vm", metrics: e.metrics}
	require.NoError(t, xml.Unmarshal([]byte(`<domain>
		<os><type arch="x86_64">hvm</type></os>
		<metadata><nova:instance xmlns:nova="http://openstack.org/xmlns/libvirt/nova/1.0">
		<nova:owner><nova:project uuid="abc">team</nova:project></nova:owner>
		</nova:instance></metadata></domain>`), &d.libvirtSchema))

	for name, labels := range gatherDomainLabels(t, e, d) {
		require.Equal(t, "vm", labels["domain"])
		require.Equal(t, "abc", labels["project_id"])
		require.Equal(t, "x86_64", labels["os_type_arch"])
		switch name {
		case "libvirt_domain_openstack_info":
			require.Equal(t, "team", labels["project_name"])
		case "libvirt_domain_info":
			require.Equal(t, "hvm", labels["os_type"])
		case "libvirt_domain_vcpu_time_seconds_total":
			require.Equal(t, "3", labels["vcpu"])
		case "libvirt_domain_block_stats_capacity_bytes":
			require.Equal(t, "vda", labels["target_device"])
		}
	}
}

func TestDomainLabelIsolation(t *testing.T) {
	plain, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1)
	require.NoError(t, err)
	configured, err := NewLibvirtExporter("", "", slog.Default(), time.Second, 1, " project_id ")
	require.NoError(t, err)
	for _, e := range []*LibvirtExporter{configured, plain} {
		d := domainMeta{domainName: "no-nova", metrics: e.metrics}
		for name, labels := range gatherDomainLabels(t, e, d) {
			if e == configured || name == "libvirt_domain_openstack_info" {
				require.Contains(t, labels, "project_id")
				require.Empty(t, labels["project_id"])
			} else {
				require.NotContains(t, labels, "project_id")
			}
		}
	}
}

func gatherDomainLabels(t *testing.T, e *LibvirtExporter, d domainMeta) map[string]prometheus.Labels {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(testDomainCollector{e, d}))
	families, err := reg.Gather()
	require.NoError(t, err)
	require.Len(t, families, 6)
	result := make(map[string]prometheus.Labels)
	for _, family := range families {
		labels := prometheus.Labels{}
		for _, label := range family.Metric[0].Label {
			labels[label.GetName()] = label.GetValue()
		}
		result[family.GetName()] = labels
	}
	return result
}

type testDomainCollector struct {
	*LibvirtExporter
	domain domainMeta
}

func (c testDomainCollector) Collect(ch chan<- prometheus.Metric) {
	d := c.domain
	labels := d.labelValues(c.metrics.labels)
	d.collectInfo(ch)
	ch <- d.metric(libvirtDomainTimedOutDesc, prometheus.GaugeValue, 0, labels...)
	ch <- d.metric(libvirtDomainInfoCpuTimeDesc, prometheus.CounterValue, 2, labels...)
	ch <- d.metric(libvirtDomainVCPUStatsTime, prometheus.CounterValue, 1, append(labels, "3")...)
	d.generateAdditionalBlockMetrics(ch, append(labels, "vda"), 1024, 0, 0, 0, 0, true, false, false, false, false)
}
