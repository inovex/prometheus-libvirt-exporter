package exporter

import (
	"encoding/xml"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/digitalocean/go-libvirt"
	"github.com/inovex/prometheus-libvirt-exporter/libvirt_schema"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two nodes with interleaved CPU IDs, plus a memory-only node.
const testCapabilities = `
<capabilities>
  <host>
    <topology>
      <cells num='3'>
        <cell id='0'>
          <memory unit='KiB'>16777216</memory>
          <cpus num='5'>
            <cpu id='0' socket_id='0' core_id='0' siblings='0'/>
            <cpu id='2' socket_id='0' core_id='1' siblings='2'/>
            <cpu id='4' socket_id='0' core_id='2' siblings='4'/>
            <cpu id='6' socket_id='0' core_id='3' siblings='6'/>
            <cpu id='8' socket_id='0' core_id='4' siblings='8'/>
          </cpus>
        </cell>
        <cell id='1'>
          <memory unit='KiB'>16777216</memory>
          <cpus num='5'>
            <cpu id='1' socket_id='1' core_id='0' siblings='1'/>
            <cpu id='3' socket_id='1' core_id='1' siblings='3'/>
            <cpu id='5' socket_id='1' core_id='2' siblings='5'/>
            <cpu id='7' socket_id='1' core_id='3' siblings='7'/>
            <cpu id='9' socket_id='1' core_id='4' siblings='9'/>
          </cpus>
        </cell>
        <cell id='2'>
          <memory unit='KiB'>16777216</memory>
          <cpus num='0'>
          </cpus>
        </cell>
      </cells>
    </topology>
  </host>
</capabilities>`

type collectorFunc func(ch chan<- prometheus.Metric)

func (f collectorFunc) Describe(ch chan<- *prometheus.Desc) { prometheus.DescribeByCollect(f, ch) }
func (f collectorFunc) Collect(ch chan<- prometheus.Metric) { f(ch) }

func TestHostNUMATopology(t *testing.T) {
	topology, err := parseHostNUMATopology(testCapabilities)
	require.NoError(t, err)
	assert.Equal(t, hostNUMATopology{0: 0, 1: 1, 2: 0, 3: 1, 4: 0, 5: 1, 6: 0, 7: 1, 8: 0, 9: 1}, topology)
	assert.Equal(t, 2, topology.cpuMapLen())

	assert.Equal(t, []int{0}, topology.nodes([]byte{0b00000101, 0}))
	assert.Equal(t, []int{1}, topology.nodes([]byte{0, 0b00000010}))
	assert.Equal(t, []int{0, 1}, topology.nodes([]byte{0xff, 0xff}))
	assert.Empty(t, topology.nodes([]byte{0, 0b11111100}), "CPUs unknown to the topology are ignored")

	topology, err = parseHostNUMATopology("<capabilities><host/></capabilities>")
	require.NoError(t, err)
	assert.Empty(t, topology)

	assert.Equal(t, 1, hostNUMATopology{7: 0}.cpuMapLen())
	assert.Equal(t, 2, hostNUMATopology{8: 0}.cpuMapLen())
}

func TestGetHostNUMATopology(t *testing.T) {
	topology, err := getHostNUMATopology(func() (string, error) { return testCapabilities, nil }, time.Minute)
	require.NoError(t, err)
	assert.Len(t, topology, 10)

	errCall := errors.New("call failed")
	_, err = getHostNUMATopology(func() (string, error) { return "", errCall }, time.Minute)
	assert.ErrorIs(t, err, errCall)

	block := make(chan struct{})
	defer close(block)
	_, err = getHostNUMATopology(func() (string, error) { <-block; return testCapabilities, nil }, time.Millisecond)
	assert.ErrorContains(t, err, "timed out")
}

func TestParseNodeset(t *testing.T) {
	for nodeset, want := range map[string][]int{
		"0":        {0},
		"0-1":      {0, 1},
		"3,0-1":    {0, 1, 3},
		"0-3,^2,8": {0, 1, 3, 8},
	} {
		got, err := parseNodeset(nodeset)
		require.NoError(t, err, nodeset)
		assert.Equal(t, want, got, nodeset)
	}
	for _, nodeset := range []string{"", "a", "1-", "2-1", "^", "-1", "0-99999999"} {
		_, err := parseNodeset(nodeset)
		assert.Error(t, err, nodeset)
	}
}

func TestMemoryBytes(t *testing.T) {
	for unit, want := range map[string]uint64{
		"": 2048, "b": 2, "bytes": 2,
		"KB": 2000, "k": 2048, "KiB": 2048,
		"MB": 2e6, "M": 2 << 20, "MiB": 2 << 20,
		"GB": 2e9, "G": 2 << 30, "GiB": 2 << 30,
		"TB": 2e12, "T": 2 << 40, "TiB": 2 << 40,
		"PiB": 2 << 50, "EiB": 2 << 60,
	} {
		got, err := memoryBytes(2, unit)
		require.NoError(t, err, unit)
		assert.Equal(t, want, got, unit)
	}
	for _, unit := range []string{"x", "xB", "KiBs", "Kx"} {
		_, err := memoryBytes(2, unit)
		assert.Error(t, err, unit)
	}
	_, err := memoryBytes(16, "EiB")
	assert.Error(t, err, "overflow")
}

func TestCollectNUMACells(t *testing.T) {
	const guestCells = `
  <memory unit='KiB'>8388608</memory>
  <cpu>
    <numa>
      <cell id='0' cpus='0-1' memory='4194304' unit='KiB'/>
      <cell id='1' cpus='2-3' memory='4194304' unit='KiB'/>
    </numa>
  </cpu>`
	const guestCellsMemory = `
libvirt_domain_numa_cell_memory_bytes{cell="0",domain="vm"} 4.294967296e+09
libvirt_domain_numa_cell_memory_bytes{cell="1",domain="vm"} 4.294967296e+09
`

	for _, tc := range []struct {
		name, domain, wantMemory, wantInfo string
	}{
		{
			name: "one host node per cell",
			domain: guestCells + `
  <numatune>
    <memory mode='strict' nodeset='0-1'/>
    <memnode cellid='0' mode='strict' nodeset='0'/>
    <memnode cellid='1' mode='preferred' nodeset='1'/>
  </numatune>`,
			wantMemory: guestCellsMemory,
			wantInfo: `
libvirt_domain_numa_cell_host_node_info{cell="0",domain="vm",mode="strict",node="0"} 1
libvirt_domain_numa_cell_host_node_info{cell="1",domain="vm",mode="preferred",node="1"} 1
`,
		},
		{
			name: "cell without memnode uses the domain-wide policy",
			domain: guestCells + `
  <numatune>
    <memory mode='interleave' nodeset='0-1'/>
    <memnode cellid='1' mode='strict' nodeset='1'/>
  </numatune>`,
			wantMemory: guestCellsMemory,
			wantInfo: `
libvirt_domain_numa_cell_host_node_info{cell="0",domain="vm",mode="interleave",node="0"} 1
libvirt_domain_numa_cell_host_node_info{cell="0",domain="vm",mode="interleave",node="1"} 1
libvirt_domain_numa_cell_host_node_info{cell="1",domain="vm",mode="strict",node="1"} 1
`,
		},
		{
			name: "no guest NUMA topology",
			domain: `
  <memory unit='KiB'>2097152</memory>
  <numatune><memory mode='strict' nodeset='1'/></numatune>`,
			wantMemory: `
libvirt_domain_numa_cell_memory_bytes{cell="0",domain="vm"} 2.147483648e+09
`,
			wantInfo: `
libvirt_domain_numa_cell_host_node_info{cell="0",domain="vm",mode="strict",node="1"} 1
`,
		},
		{
			name: "memory devices are not included",
			domain: `
  <memory unit='KiB'>12582912</memory>
  <cpu><numa><cell id='0' cpus='0-1' memory='8388608' unit='KiB'/></numa></cpu>
  <numatune><memnode cellid='0' mode='strict' nodeset='0'/></numatune>
  <devices>
    <memory model='dimm'>
      <source><nodemask>1</nodemask></source>
      <target><size unit='KiB'>4194304</size><node>0</node></target>
    </memory>
  </devices>`,
			wantMemory: `
libvirt_domain_numa_cell_memory_bytes{cell="0",domain="vm"} 8.589934592e+09
`,
			wantInfo: `
libvirt_domain_numa_cell_host_node_info{cell="0",domain="vm",mode="strict",node="0"} 1
`,
		},
		{
			name:       "not bound",
			domain:     guestCells,
			wantMemory: guestCellsMemory,
		},
		{
			name:       "automatic placement has no nodeset",
			domain:     guestCells + `<numatune><memory mode='strict' placement='auto'/></numatune>`,
			wantMemory: guestCellsMemory,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var domain libvirt_schema.Domain
			require.NoError(t, xml.Unmarshal([]byte("<domain>"+tc.domain+"</domain>"), &domain))
			cells, err := domainNUMACells(domain)
			require.NoError(t, err)

			want := `
# HELP libvirt_domain_numa_cell_memory_bytes Configured initial memory of the guest NUMA cell, in bytes, without memory devices such as DIMMs. Domains without a guest NUMA topology have a single cell 0.
# TYPE libvirt_domain_numa_cell_memory_bytes gauge` + tc.wantMemory
			if tc.wantInfo != "" {
				want += `# HELP libvirt_domain_numa_cell_host_node_info Host NUMA nodes in the memory policy configured for the guest NUMA cell. Not emitted when no nodes are configured.
# TYPE libvirt_domain_numa_cell_host_node_info gauge` + tc.wantInfo
			}
			collector := collectorFunc(func(ch chan<- prometheus.Metric) { collectNUMACells(ch, "vm", cells) })
			assert.NoError(t, testutil.CollectAndCompare(collector, strings.NewReader(want)))
		})
	}
}

func TestCollectVCPUHostNodes(t *testing.T) {
	topology, err := parseHostNUMATopology(testCapabilities)
	require.NoError(t, err)

	vcpus := []libvirt.VcpuInfo{
		{Number: 0, State: int32(libvirt.VCPURunning)},
		{Number: 1, State: int32(libvirt.VCPUOffline)},
		{Number: 2, State: int32(libvirt.VCPUBlocked)},
		{Number: 3, State: int32(libvirt.VCPURunning)},
	}
	cpuMaps := []byte{
		0b00000101, 0, // CPUs 0 and 2
		0xff, 0b00000011, // all CPUs, but the vCPU is offline
		0, 0b00000010, // CPU 9
		0xff, 0b00000011, // all CPUs
	}
	collector := collectorFunc(func(ch chan<- prometheus.Metric) {
		collectVCPUHostNodes(ch, "vm", topology, vcpus, cpuMaps, topology.cpuMapLen())
	})
	assert.NoError(t, testutil.CollectAndCompare(collector, strings.NewReader(`
# HELP libvirt_domain_vcpu_host_numa_node_info Host NUMA nodes the vCPU is allowed to run on, based on its CPU affinity.
# TYPE libvirt_domain_vcpu_host_numa_node_info gauge
libvirt_domain_vcpu_host_numa_node_info{domain="vm",node="0",vcpu="0"} 1
libvirt_domain_vcpu_host_numa_node_info{domain="vm",node="1",vcpu="2"} 1
libvirt_domain_vcpu_host_numa_node_info{domain="vm",node="0",vcpu="3"} 1
libvirt_domain_vcpu_host_numa_node_info{domain="vm",node="1",vcpu="3"} 1
`)))
}
