package exporter

import (
	"encoding/xml"
	"log/slog"
	"testing"
	"time"

	"github.com/digitalocean/go-libvirt"
	"github.com/prometheus/client_golang/prometheus"
)

// One NOWAIT response can contain unrelated groups and omit individual counters.
func TestMixedDomainStats(t *testing.T) {
	var domain domainMeta
	if err := xml.Unmarshal([]byte(`<domain><devices>
		<disk device="disk"><target dev="vda"/></disk>
		<interface><target dev="tap0"/></interface>
	</devices></domain>`), &domain.libvirtSchema); err != nil {
		t.Fatal(err)
	}
	domain.stats = []libvirt.DomainStatsRecord{{Params: []libvirt.TypedParam{
		{Field: "net.0.name", Value: *libvirt.NewTypedParamValueString("tap0")},
		{Field: "net.0.rx.bytes", Value: *libvirt.NewTypedParamValueUllong(20)},
		{Field: "block.0.name", Value: *libvirt.NewTypedParamValueString("vda")},
		{Field: "block.0.rd.bytes", Value: *libvirt.NewTypedParamValueUllong(40)},
		{Field: "block.0.capacity", Value: *libvirt.NewTypedParamValueUllong(100)},
		{Field: "balloon.current", Value: *libvirt.NewTypedParamValueUllong(512)},
		{Field: "vcpu.0.time", Value: *libvirt.NewTypedParamValueUllong(123)},
	}}}
	ch := make(chan prometheus.Metric, 64)
	for _, collect := range []collectFunc{CollectDomainBlockDeviceInfo, CollectDomainNetworkInfo, CollectDomainMemoryStatInfo, CollectDomainVCPUInfo} {
		if err, timedOut := collect(ch, nil, domain, []string{"guest"}, slog.Default(), time.Second); err != nil || timedOut {
			t.Fatalf("collect: %v, timeout: %t", err, timedOut)
		}
	}
	close(ch)
	counts := make(map[*prometheus.Desc]int)
	for m := range ch {
		counts[m.Desc()]++
	}
	for _, desc := range []*prometheus.Desc{libvirtDomainInterfaceRxBytesDesc, libvirtDomainBlockStatsRdBytesDesc, libvirtDomainBlockCapacityBytesDesc, libvirtDomainMemoryStatsCurrentBalloonBytesDesc, libvirtDomainVCPUStatsTime} {
		if counts[desc] != 1 {
			t.Errorf("expected one sample for %s, got %d", desc, counts[desc])
		}
	}
	if counts[libvirtDomainBlockStatsWrBytesDesc] != 0 {
		t.Error("missing write counter was exported")
	}
}
