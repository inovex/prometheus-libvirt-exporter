package exporter

import (
	"encoding/xml"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/digitalocean/go-libvirt"
	"github.com/inovex/prometheus-libvirt-exporter/libvirt_schema"
	"github.com/prometheus/client_golang/prometheus"
)

// hostNUMATopology maps the ID of each host CPU to the ID of its NUMA node.
type hostNUMATopology map[int]int

// numaCell is a guest NUMA cell and the memory policy configured for it.
type numaCell struct {
	id          int
	memoryBytes uint64 // initial memory, without memory devices
	mode        string
	hostNodes   []int // empty if no host nodes are configured
}

// parseHostNUMATopology extracts the NUMA topology from the libvirt capabilities XML.
func parseHostNUMATopology(capabilities string) (hostNUMATopology, error) {
	var caps libvirt_schema.Capabilities
	if err := xml.Unmarshal([]byte(capabilities), &caps); err != nil {
		return nil, fmt.Errorf("failed to unmarshal capabilities: %w", err)
	}

	topology := make(hostNUMATopology)
	for _, cell := range caps.Host.Topology.Cells {
		for _, cpu := range cell.CPUs {
			topology[cpu.ID] = cell.ID
		}
	}
	return topology, nil
}

// cpuMapLen returns the number of bytes a CPU bitmap needs to cover all CPUs of the host.
func (t hostNUMATopology) cpuMapLen() int {
	maxCPU := -1
	for cpu := range t {
		maxCPU = max(maxCPU, cpu)
	}
	return (maxCPU + 8) / 8
}

// nodes returns the sorted host NUMA nodes that contain at least one CPU of the given CPU bitmap.
func (t hostNUMATopology) nodes(cpuMap []byte) []int {
	var nodes []int
	for cpu, node := range t {
		if cpu/8 < len(cpuMap) && cpuMap[cpu/8]&(1<<(cpu%8)) != 0 && !slices.Contains(nodes, node) {
			nodes = append(nodes, node)
		}
	}
	slices.Sort(nodes)
	return nodes
}

// parseNodeset parses a libvirt nodeset such as "0-3,^2,8".
func parseNodeset(nodeset string) ([]int, error) {
	set := make(map[int]struct{})
	for _, part := range strings.Split(nodeset, ",") {
		part = strings.TrimSpace(part)
		if excluded, ok := strings.CutPrefix(part, "^"); ok {
			node, err := strconv.ParseUint(excluded, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("invalid nodeset %q: %w", nodeset, err)
			}
			delete(set, int(node))
			continue
		}

		first, last, isRange := strings.Cut(part, "-")
		if !isRange {
			last = first
		}
		start, err := strconv.ParseUint(first, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid nodeset %q: %w", nodeset, err)
		}
		end, err := strconv.ParseUint(last, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid nodeset %q: %w", nodeset, err)
		}
		if end < start {
			return nil, fmt.Errorf("invalid nodeset %q: descending range", nodeset)
		}
		for node := start; node <= end; node++ {
			set[int(node)] = struct{}{}
		}
	}

	nodes := make([]int, 0, len(set))
	for node := range set {
		nodes = append(nodes, node)
	}
	slices.Sort(nodes)
	return nodes, nil
}

// memoryBytes converts a memory size to bytes. The unit follows the rules of libvirt:
// it is case-insensitive, "KB" is 1000 bytes, "K" and "KiB" are 1024 bytes, and the default is KiB.
func memoryBytes(value uint64, unit string) (uint64, error) {
	multiplier := uint64(1024)
	switch u := strings.ToLower(unit); u {
	case "":
	case "b", "byte", "bytes":
		multiplier = 1
	default:
		exponent := strings.IndexByte("kmgtpe", u[0]) + 1
		base := uint64(1024)
		switch u[1:] {
		case "", "ib":
		case "b":
			base = 1000
		default:
			exponent = 0
		}
		if exponent == 0 {
			return 0, fmt.Errorf("unknown memory unit %q", unit)
		}
		multiplier = 1
		for range exponent {
			multiplier *= base
		}
	}

	if value > math.MaxUint64/multiplier {
		return 0, fmt.Errorf("memory size %d %s is too large", value, unit)
	}
	return value * multiplier, nil
}

// domainNUMACells returns the guest NUMA cells of a domain.
// A domain without a guest NUMA topology is treated as a single cell 0 with all of its memory.
// Memory devices such as DIMMs are not included, as they can override the memory policy of their cell.
func domainNUMACells(domain libvirt_schema.Domain) ([]numaCell, error) {
	schemaCells := domain.CPU.NUMA.Cells
	if len(schemaCells) == 0 {
		schemaCells = []libvirt_schema.NUMACell{{ID: 0, Memory: domain.Memory.Value, Unit: domain.Memory.Unit}}
	}

	cells := make([]numaCell, 0, len(schemaCells))
	for _, schemaCell := range schemaCells {
		memory, err := memoryBytes(schemaCell.Memory, schemaCell.Unit)
		if err != nil {
			return nil, fmt.Errorf("NUMA cell %d: %w", schemaCell.ID, err)
		}

		// A memnode takes precedence over the domain-wide policy.
		mode, nodeset := domain.NUMATune.Memory.Mode, domain.NUMATune.Memory.Nodeset
		for _, memNode := range domain.NUMATune.MemNodes {
			if memNode.CellID == schemaCell.ID {
				mode, nodeset = memNode.Mode, memNode.Nodeset
				break
			}
		}

		cell := numaCell{id: schemaCell.ID, memoryBytes: memory, mode: mode}
		if nodeset != "" {
			if cell.hostNodes, err = parseNodeset(nodeset); err != nil {
				return nil, fmt.Errorf("NUMA cell %d: %w", schemaCell.ID, err)
			}
		}
		cells = append(cells, cell)
	}
	return cells, nil
}

// getHostNUMATopology retrieves the NUMA topology of the host with the given ConnectGetCapabilities call.
func getHostNUMATopology(connectGetCapabilities func() (string, error), timeout time.Duration) (hostNUMATopology, error) {
	type capabilitiesResult struct {
		capabilities string
		err          error
	}
	chRes := make(chan capabilitiesResult, 1)
	go func() {
		var res capabilitiesResult
		res.capabilities, res.err = connectGetCapabilities()
		chRes <- res
	}()

	select {
	case res := <-chRes:
		if res.err != nil {
			return nil, fmt.Errorf("failed to ConnectGetCapabilities: %w", res.err)
		}
		return parseHostNUMATopology(res.capabilities)
	case <-time.After(timeout):
		return nil, fmt.Errorf("call to ConnectGetCapabilities has timed out")
	}
}

// CollectDomainNUMAInfo collects the NUMA placement of the memory and the vCPUs of a domain.
// Except for timeouts, errors are only logged, as the placement is not available for every kind of domain.
func CollectDomainNUMAInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	cells, err := domainNUMACells(domain.libvirtSchema)
	if err != nil {
		logger.Warn("failed to get NUMA cells of domain", "domain", domain.domainName, "msg", err)
	}
	collectNUMACells(ch, domain.domainName, cells)

	maxVCPUs := domain.libvirtSchema.VCPU
	if len(domain.hostTopology) == 0 || maxVCPUs == 0 {
		return nil, false
	}

	type vcpusResult struct {
		vcpus   []libvirt.VcpuInfo
		cpuMaps []byte
		err     error
	}
	mapLen := domain.hostTopology.cpuMapLen()
	chRes := make(chan vcpusResult, 1)
	go func() {
		var res vcpusResult
		// The CPU affinity is the one of the vCPU threads, not the one configured in the domain XML.
		res.vcpus, res.cpuMaps, res.err = l.DomainGetVcpus(domain.libvirtDomain, int32(maxVCPUs), int32(mapLen))
		chRes <- res
	}()

	select {
	case res := <-chRes:
		if res.err != nil {
			logger.Warn("failed to DomainGetVcpus", "domain", domain.domainName, "msg", res.err)
			return nil, false
		}
		collectVCPUHostNodes(ch, domain.domainName, domain.hostTopology, res.vcpus, res.cpuMaps, mapLen)
	case <-time.After(timeout):
		return fmt.Errorf("call to DomainGetVcpus has timed out"), true
	}

	return nil, false
}

func collectNUMACells(ch chan<- prometheus.Metric, domainName string, cells []numaCell) {
	for _, cell := range cells {
		cellID := strconv.Itoa(cell.id)
		ch <- prometheus.MustNewConstMetric(
			libvirtDomainNUMACellMemoryBytesDesc,
			prometheus.GaugeValue,
			float64(cell.memoryBytes),
			domainName, cellID)
		for _, node := range cell.hostNodes {
			ch <- prometheus.MustNewConstMetric(
				libvirtDomainNUMACellHostNodeInfoDesc,
				prometheus.GaugeValue,
				1.0,
				domainName, cellID, strconv.Itoa(node), cell.mode)
		}
	}
}

func collectVCPUHostNodes(ch chan<- prometheus.Metric, domainName string, topology hostNUMATopology, vcpus []libvirt.VcpuInfo, cpuMaps []byte, mapLen int) {
	for i, vcpu := range vcpus {
		if len(cpuMaps) < (i+1)*mapLen {
			return
		}
		// QEMU leaves out offline vCPUs, but other drivers such as Xen return them.
		if libvirt.VCPUState(vcpu.State) == libvirt.VCPUOffline {
			continue
		}
		for _, node := range topology.nodes(cpuMaps[i*mapLen : (i+1)*mapLen]) {
			ch <- prometheus.MustNewConstMetric(
				libvirtDomainVCPUHostNUMANodeInfoDesc,
				prometheus.GaugeValue,
				1.0,
				domainName, strconv.FormatUint(uint64(vcpu.Number), 10), strconv.Itoa(node))
		}
	}
}
