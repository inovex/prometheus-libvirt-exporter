package exporter

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"log/slog"

	"github.com/digitalocean/go-libvirt"
	"github.com/digitalocean/go-libvirt/socket/dialers"
	"github.com/inovex/prometheus-libvirt-exporter/libvirt_schema"
	"github.com/prometheus/client_golang/prometheus"
)

const namespace = "libvirt"

var (
	libvirtUpDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "", "up"),
		"Whether scraping libvirt's metrics was successful.",
		nil,
		nil)

	libvirtDomainTimedOutDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain", "timed_out"),
		"Whether scraping libvirt's domain metrics has timed out.",
		[]string{"domain"},
		nil)

	libvirtVersionsInfoDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "", "versions_info"),
		"Versions of the running hypervisor and of the libvirt daemon as labels.",
		[]string{"hypervisor_running", "libvirtd_running"},
		nil)

	libvirtDomainNumbers = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "", "domains"),
		"Number of domains",
		nil,
		nil)

	//domain info
	libvirtDomainState = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_info", "state"),
		"Code of the domain state",
		[]string{"domain", "state_desc"},
		nil)
	libvirtDomainInfoMaxMemDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_info", "maximum_memory_bytes"),
		"Maximum allowed memory of the domain, in bytes.",
		[]string{"domain"},
		nil)
	libvirtDomainInfoMemoryDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_info", "memory_usage_bytes"),
		"Memory usage of the domain, in bytes.",
		[]string{"domain"},
		nil)
	libvirtDomainInfoNrVirtCpuDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_info", "virtual_cpus"),
		"Number of virtual CPUs for the domain.",
		[]string{"domain"},
		nil)
	libvirtDomainInfoCpuTimeDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_info", "cpu_time_seconds_total"),
		"Amount of CPU time used by the domain, in seconds.",
		[]string{"domain"},
		nil)

	//domain job info
	libvirtDomainJobTypeDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "type"),
		"Code of the domain job type",
		[]string{"domain"},
		nil)
	libvirtDomainJobTimeElapsedDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "time_elapsed_seconds"),
		"Time elapsed since the start of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobTimeRemainingDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "time_remaining_seconds"),
		"Time remaining until the end of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobDataTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "data_total_bytes"),
		"Data total of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobDataProcessedDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "data_processed_bytes"),
		"Data processed of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobDataRemainingDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "data_remaining_bytes"),
		"Data remaining of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobMemTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "memory_total_bytes"),
		"Memory total of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobMemProcessedDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "memory_processed_bytes"),
		"Memory processed of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobMemRemainingDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "memory_remaining_bytes"),
		"Memory remaining of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobFileTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "file_total_bytes"),
		"File total of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobFileProcessedDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "file_processed_bytes"),
		"File processed of the domain job",
		[]string{"domain"},
		nil)
	libvirtDomainJobFileRemainingDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_job_info", "file_remaining_bytes"),
		"File remaining of the domain job",
		[]string{"domain"},
		nil)

	//domain memory stats
	libvirtDomainMemoryStatsCurrentBalloonBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "current_balloon_bytes"),
		"Current balloon value (in bytes).",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsMaximumBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "maximum_bytes"),
		"Maximum memory used by the domain (the maximum amount of memory that can be used by the domain)",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsSwapInBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "swap_in_bytes"),
		"Memory swapped in for this domain(the total amount of data read from swap space)",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsSwapOutBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "swap_out_bytes"),
		"Memory swapped out for this domain (the total amount of memory written out to swap space)",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsMajorFaultTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "major_fault_total"),
		"Page faults occur when a process makes a valid access to virtual memory that is not available. "+
			"When servicing the page fault, if disk IO is required, it is considered a major fault.",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsMinorFaultTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "minor_fault_total"),
		"Page faults occur when a process makes a valid access to virtual memory that is not available. "+
			"When servicing the page not fault, if disk IO is required, it is considered a minor fault.",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsUnusedBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "unused_bytes"),
		"Memory unused by the domain",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsAvailableInBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "available_bytes"),
		"Memory available to the domain",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsUsableBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "usable_bytes"),
		"Memory usable by the domain (corresponds to 'Available' in /proc/meminfo)",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsLastUpdateDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "last_update_timestamp_seconds"),
		"Last time the memory stats were updated for this domain, in seconds since epoch.",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsDiskCachesBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "disk_caches_bytes"),
		"Memory used by disk caches for this domain",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsHugeTLBPageAllocTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "hugetlb_pgalloc_total"),
		"The number of successful huge page allocations from inside the domain via virtio balloon",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsHugeTLBPageFailTotalDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "hugetlb_pgfail_total"),
		"The number of failed huge page allocations from inside the domain via virtio balloon",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatsRssBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "rss_bytes"),
		"Resident Set Size of the process running the domain",
		[]string{"domain"},
		nil)
	libvirtDomainMemoryStatUsedPercentDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_memory_stats", "used_percent"),
		"The amount of memory in percent, that used by domain.",
		[]string{"domain"},
		nil)

	//domain block stats
	libvirtDomainBlockStatsInfo = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "info"),
		"Metadata information on block devices.",
		[]string{"domain", "disk_type", "target_bus", "driver_name", "driver_type", "driver_cache", "driver_discard", "source_file", "source_dev", "source_protocol", "target_device", "serial"},
		nil)
	libvirtDomainBlockStatsRdBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "read_bytes_total"),
		"Number of bytes read from a block device, in bytes.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockStatsRdReqDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "read_requests_total"),
		"Number of read requests from a block device.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockStatsWrBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "write_bytes_total"),
		"Number of bytes written from a block device, in bytes.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockStatsWrReqDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "write_requests_total"),
		"Number of write requests from a block device.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockRdTotalTimeSecondsDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "read_time_seconds_total"),
		"Total time spent on reads from a block device, in seconds.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockWrTotalTimesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "write_time_seconds_total"),
		"Total time spent on writes on a block device, in seconds",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockFlushReqDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "flush_requests_total"),
		"Total flush requests from a block device.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockFlushTotalTimeSecondsDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "flush_time_seconds_total"),
		"Total time in seconds spent on cache flushing to a block device",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockCapacityBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_stats", "capacity_bytes"),
		"Logical size in bytes of the block device	backing image.",
		[]string{"domain", "target_device"},
		nil)

	//domain block iotune stats
	libvirtDomainBlockBlkDevIotuneEnabled = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "enabled"),
		"Whether any I/O throttling (iotune) is configured on the block device. 1 if configured, 0 otherwise",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneTotalBytesSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "total_bytes_sec"),
		"Maximum total (read + write) throughput, in bytes per second. Cannot be combined with read_bytes_sec or write_bytes_sec. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneReadBytesSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "read_bytes_sec"),
		"Maximum read throughput, in bytes per second. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneWriteBytesSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "write_bytes_sec"),
		"Maximum write throughput, in bytes per second. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneTotalIopsSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "total_iops_sec"),
		"Maximum total (read + write) I/O operations per second. Cannot be combined with read_iops_sec or write_iops_sec. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneReadIopsSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "read_iops_sec"),
		"Maximum read I/O operations per second. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneWriteIopsSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "write_iops_sec"),
		"Maximum write I/O operations per second. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneTotalBytesSecMax = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "total_bytes_sec_max"),
		"Maximum total throughput burst allowed, in bytes per second. It permits short bursts above total_bytes_sec. Cannot be combined with read_bytes_sec_max or write_bytes_sec_max. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneReadBytesSecMax = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "read_bytes_sec_max"),
		"Maximum read throughput burst allowed, in bytes per second. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneWriteBytesSecMax = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "write_bytes_sec_max"),
		"Maximum write throughput burst allowed, in bytes per second. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneTotalIopsSecMax = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "total_iops_sec_max"),
		"Maximum total I/O operations burst allowed. Cannot be combined with read_iops_sec_max or write_iops_sec_max. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneReadIopsSecMax = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "read_iops_sec_max"),
		"Maximum read I/O operations burst allowed. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneWriteIopsSecMax = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "write_iops_sec_max"),
		"Maximum write I/O operations burst allowed. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneTotalBytesSecMaxLength = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "total_bytes_sec_max_length"),
		"Duration in seconds for which the total throughput burst limit (total_bytes_sec_max) may be sustained. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneReadBytesSecMaxLength = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "read_bytes_sec_max_length"),
		"Duration in seconds for which the read throughput burst limit (read_bytes_sec_max) may be sustained. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneWriteBytesSecMaxLength = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "write_bytes_sec_max_length"),
		"Duration in seconds for which the write throughput burst limit (write_bytes_sec_max) may be sustained. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneTotalIopsSecMaxLength = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "total_iops_sec_max_length"),
		"Duration in seconds for which the total I/O operations burst limit (total_iops_sec_max) may be sustained. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneReadIopsSecMaxLength = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "read_iops_sec_max_length"),
		"Duration in seconds for which the read I/O operations burst limit (read_iops_sec_max) may be sustained. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneWriteIopsSecMaxLength = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "write_iops_sec_max_length"),
		"Duration in seconds for which the write I/O operations burst limit (write_iops_sec_max) may be sustained. Not emitted when not set",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainBlockBlkDevIotuneSizeIopsSec = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_block_blkdeviotune", "size_iops_sec"),
		"Size, in bytes, that counts as one I/O operation for IOPS throttling. Larger requests are counted as multiple operations (e.g. a request of 2x this size counts as 2 I/Os). Not emitted when not set (requests are not normalized by size)",
		[]string{"domain", "target_device"},
		nil)

	//domain interface stats
	libvirtDomainInterfaceInfo = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "info"),
		"Metadata on network interfaces.",
		[]string{"domain", "interface_type", "source_bridge", "target_device", "mac_address", "model_type", "mtu_size"},
		nil)
	libvirtDomainInterfaceRxBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "receive_bytes_total"),
		"Number of bytes received on a network interface, in bytes.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceRxPacketsDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "receive_packets_total"),
		"Number of packets received on a network interface.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceRxErrsDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "receive_errors_total"),
		"Number of packet receive errors on a network interface.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceRxDropDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "receive_drops_total"),
		"Number of packet receive drops on a network interface.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceTxBytesDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "transmit_bytes_total"),
		"Number of bytes transmitted on a network interface, in bytes.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceTxPacketsDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "transmit_packets_total"),
		"Number of packets transmitted on a network interface.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceTxErrsDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "transmit_errors_total"),
		"Number of packet transmit errors on a network interface.",
		[]string{"domain", "target_device"},
		nil)
	libvirtDomainInterfaceTxDropDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_interface_stats", "transmit_drops_total"),
		"Number of packet transmit drops on a network interface.",
		[]string{"domain", "target_device"},
		nil)

	// domain vcpu stats
	libvirtDomainVCPUStatsCurrent = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_vcpu", "current"),
		"Number of current online vCPUs.",
		[]string{"domain"},
		nil)
	libvirtDomainVCPUStatsMaximum = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_vcpu", "maximum"),
		"Number of maximum online vCPUs.",
		[]string{"domain"},
		nil)
	libvirtDomainVCPUStatsState = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_vcpu", "state"),
		"State of the vCPU.",
		[]string{"domain", "vcpu"},
		nil)
	libvirtDomainVCPUStatsTime = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_vcpu", "time_seconds_total"),
		"Time spent by the virtual CPU.",
		[]string{"domain", "vcpu"},
		nil)
	libvirtDomainVCPUStatsWait = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_vcpu", "wait_seconds_total"),
		"Time the vCPU wants to run, but the host scheduler has something else running ahead of it.",
		[]string{"domain", "vcpu"},
		nil)
	libvirtDomainVCPUStatsDelay = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain_vcpu", "delay_seconds_total"),
		"Time the vCPU spent waiting in the queue instead of running. Exposed to the VM as steal time.",
		[]string{"domain", "vcpu"},
		nil)

	// storage pool stats
	libvirtStoragePoolState = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "storage_pool", "state"),
		"State of the storage pool.",
		[]string{"storage_pool"},
		nil)
	libvirtStoragePoolCapacity = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "storage_pool", "capacity_bytes"),
		"Size of the storage pool in logical bytes.",
		[]string{"storage_pool"},
		nil)
	libvirtStoragePoolAllocation = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "storage_pool", "allocation_bytes"),
		"Current allocation bytes of the storage pool.",
		[]string{"storage_pool"},
		nil)
	libvirtStoragePoolAvailable = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "storage_pool", "available_bytes"),
		"Remaining free space of the storage pool in bytes.",
		[]string{"storage_pool"},
		nil)
	libvirtPoolTimedOutDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "storage_pool", "timed_out"),
		"Whether scraping libvirt's pool metrics has timed out.",
		[]string{"storage_pool"},
		nil)

	// info metrics
	libvirtDomainInfoDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain", "info"),
		"Metadata labels for the domain.",
		[]string{"domain", "os_type", "os_type_arch", "os_type_machine"},
		nil)

	// info metrics from metadata extracted OpenStack Nova
	libvirtDomainOpenstackInfoDesc = newDomainDesc(
		prometheus.BuildFQName(namespace, "domain", "openstack_info"),
		"OpenStack Metadata labels for the domain.",
		[]string{"domain", "instance_name", "instance_id", "flavor_name", "user_name", "user_id", "project_name", "project_id", "hostname"},
		nil)

	domainState = map[libvirt_schema.DomainState]string{
		libvirt_schema.DOMAIN_NOSTATE:     "no state",
		libvirt_schema.DOMAIN_RUNNING:     "the domain is running",
		libvirt_schema.DOMAIN_BLOCKED:     "the domain is blocked on resource",
		libvirt_schema.DOMAIN_PAUSED:      "the domain is paused by user",
		libvirt_schema.DOMAIN_SHUTDOWN:    "the domain is being shut down",
		libvirt_schema.DOMAIN_SHUTOFF:     "the domain is shut off",
		libvirt_schema.DOMAIN_CRASHED:     "the domain is crashed",
		libvirt_schema.DOMAIN_PMSUSPENDED: "the domain is suspended by guest power management",
		libvirt_schema.DOMAIN_LAST:        "this enum value will increase over time as new events are added to the libvirt API",
	}

	additionalBlockStatName = regexp.MustCompile(`block\.(\d+)\.(.+)`)
	bdevNameRegex           = regexp.MustCompile(`block\.(\d+)\.name`)
	bdevMetricsRegex        = regexp.MustCompile(`block\.(\d+)\..+`)
	bdevMetricRegexTemplate = `block\.%s\.(.+)`
	intNameRegex            = regexp.MustCompile(`net\.(\d+)\.name`)
	intMetricsRegex         = regexp.MustCompile(`net\.(\d+)\.(rx|tx)\.(\w+)`)
	intMetricRegexTemplate  = `net\.%s\.(.+)`
)

type collectFunc func(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool)

type domainMeta struct {
	domainName string
	hostname   string
	metrics    *domainMetrics

	libvirtDomain libvirt.Domain
	libvirtSchema libvirt_schema.Domain
}

// LibvirtExporter implements a Prometheus exporter for libvirt state.
type LibvirtExporter struct {
	uri    string
	driver libvirt.ConnectURI

	logger *slog.Logger

	timeout               time.Duration
	maxConcurrentCollects int
	metrics               *domainMetrics
}

// DomainStatsRecord is a struct to hold the domain stats record.
type DomainStatsRecord struct {
	DomainStatsRecord []libvirt.DomainStatsRecord
	err               error
}

// NewLibvirtExporter creates a new Prometheus exporter for libvirt.
func NewLibvirtExporter(uri string, driver libvirt.ConnectURI, logger *slog.Logger, timeout time.Duration, maxConcurrentCollects int, domainLabels ...string) (*LibvirtExporter, error) {
	metrics, err := newDomainMetrics(domainLabels)
	if err != nil {
		return nil, err
	}
	return &LibvirtExporter{
		metrics:               metrics,
		uri:                   uri,
		driver:                driver,
		logger:                logger,
		timeout:               timeout,
		maxConcurrentCollects: maxConcurrentCollects,
	}, nil
}

// DomainsFromLibvirt retrives all domains from the libvirt socket and enriches them with some meta information.
func DomainsFromLibvirt(l *libvirt.Libvirt, logger *slog.Logger) ([]domainMeta, error) {
	return defaultDomainMetrics().domainsFromLibvirt(l, logger)
}

type domainSource interface {
	ConnectListAllDomains(int32, libvirt.ConnectListAllDomainsFlags) ([]libvirt.Domain, uint32, error)
	ConnectGetHostname() (string, error)
	DomainGetXMLDesc(libvirt.Domain, libvirt.DomainXMLFlags) (string, error)
}

func (m *domainMetrics) domainsFromLibvirt(l domainSource, logger *slog.Logger) ([]domainMeta, error) {
	domains, _, err := l.ConnectListAllDomains(1, 0)
	if err != nil {
		logger.Error("failed to load domains", "msg", err)
		return nil, err
	}

	// The exporter may run in a container with a different hostname.
	hostname, err := l.ConnectGetHostname()
	if err != nil {
		logger.Warn("failed to get libvirt hostname", "msg", err)
		hostname = ""
	}
	hostname, _, _ = strings.Cut(hostname, ".")

	lvDomains := make([]domainMeta, len(domains))
	for idx, domain := range domains {
		lvDomains[idx].metrics = m
		lvDomains[idx].hostname = hostname
		xmlDesc, err := l.DomainGetXMLDesc(domain, 0)
		if err != nil {
			logger.Error("failed to DomainGetXMLDesc", "domain", domain.Name, "msg", err)
			continue
		}
		var libvirtSchema libvirt_schema.Domain
		if err = xml.Unmarshal([]byte(xmlDesc), &libvirtSchema); err != nil {
			logger.Error("failed to unmarshal domain", "domain", domain.Name, "msg", err)
			continue
		}

		lvDomains[idx].libvirtDomain = domain
		lvDomains[idx].libvirtSchema = libvirtSchema

		lvDomains[idx].domainName = domain.Name
	}

	return lvDomains, nil
}

// Collect scrapes Prometheus metrics from libvirt.
func (e *LibvirtExporter) Collect(ch chan<- prometheus.Metric) {
	if err := e.metrics.collectFromLibvirt(ch, e.uri, e.driver, e.logger, e.timeout, e.maxConcurrentCollects); err != nil {
		e.logger.Error("failed to collect metrics", "msg", err)
	}
}

// CollectFromLibvirt obtains Prometheus metrics from all domains in a libvirt setup.
func CollectFromLibvirt(ch chan<- prometheus.Metric, uri string, driver libvirt.ConnectURI, logger *slog.Logger, timeout time.Duration, maxConcurrentCollects int) (err error) {
	return defaultDomainMetrics().collectFromLibvirt(ch, uri, driver, logger, timeout, maxConcurrentCollects)
}

func (m *domainMetrics) collectFromLibvirt(ch chan<- prometheus.Metric, uri string, driver libvirt.ConnectURI, logger *slog.Logger, timeout time.Duration, maxConcurrentCollects int) (err error) {
	var (
		wg    sync.WaitGroup
		pools []libvirt.StoragePool
	)

	dialer := dialers.NewLocal(dialers.WithSocket(uri), dialers.WithLocalTimeout(5*time.Second))
	l := libvirt.NewWithDialer(dialer)
	if err = l.ConnectToURI(driver); err != nil {
		logger.Error("failed to connect", "msg", err)
		// if we cannot connect to libvirt, we set the up metric to 0
		ch <- prometheus.MustNewConstMetric(
			libvirtUpDesc,
			prometheus.GaugeValue,
			0.0)
		return err
	}

	defer func() {
		if err := l.Disconnect(); err != nil {
			logger.Error("failed to disconnect", "msg", err)
		}
	}()

	// if we can connect to libvirt, we set the up metric to 1
	ch <- prometheus.MustNewConstMetric(
		libvirtUpDesc,
		prometheus.GaugeValue,
		1.0)

	CollectVersions(ch, l, logger)

	// get all domains
	// see https://libvirt.org/html/libvirt-libvirt-domain.html
	domains, err := m.domainsFromLibvirt(l, logger)
	if err != nil {
		logger.Error("failed to retrieve domains from Libvirt", "msg", err)
		return err
	}

	// set the number of domains metric
	domainNumber := len(domains)
	ch <- prometheus.MustNewConstMetric(
		libvirtDomainNumbers,
		prometheus.GaugeValue,
		float64(domainNumber))

	// get all storage pools
	// see https://libvirt.org/html/libvirt-libvirt-storage.html
	if pools, _, err = l.ConnectListAllStoragePools(1, 0); err != nil {
		logger.Error("failed to collect storage pools", "msg", err)
		return err
	}

	// create a buffered channel for domains and pools
	domainChan := make(chan domainMeta, len(domains))
	poolChan := make(chan libvirt.StoragePool, len(pools))

	for _, domain := range domains {
		domainChan <- domain
	}

	for _, pool := range pools {
		poolChan <- pool
	}

	// worker function to process domains and pools concurrently
	worker := func() {
		defer wg.Done()
		for {
			select {
			case domain := <-domainChan:
				if err, hasTimedOut := CollectDomain(ch, l, domain, logger, timeout); err != nil {
					logger.Error("failed to collect domain", "domain", domain.domainName, "msg", err)
					if hasTimedOut {
						ch <- domain.metric(libvirtDomainTimedOutDesc, prometheus.GaugeValue, 1, domain.labelValues(m.labels)...)
						logger.Error("call to CollectDomain has timed out", "domain", domain.domainName)
					}
				} else {
					ch <- domain.metric(libvirtDomainTimedOutDesc, prometheus.GaugeValue, 0, domain.labelValues(m.labels)...)
				}
			case pool := <-poolChan:
				if err, hasTimedOut := CollectStoragePoolInfo(ch, l, pool, logger, timeout); err != nil {
					logger.Error("failed to collect storage pool", "pool", pool.Name, "msg", err)
					if hasTimedOut {
						logger.Error("call to CollectStoragePool has timed out", "pool", pool.Name)
						ch <- prometheus.MustNewConstMetric(libvirtPoolTimedOutDesc, prometheus.GaugeValue, float64(1), pool.Name)
					}
				} else {
					ch <- prometheus.MustNewConstMetric(libvirtPoolTimedOutDesc, prometheus.GaugeValue, float64(0), pool.Name)
				}
			default:
				return // no more domains or pool to process
			}
		}
	}

	// start workers to process domains and pools concurrently
	wg.Add(maxConcurrentCollects)
	for range maxConcurrentCollects {
		go worker()
	}

	// wait for all workers to finish
	wg.Wait()

	return nil
}

// formatVersion turns a libvirt version number (major * 1,000,000 + minor * 1,000 + release) into "major.minor.release".
func formatVersion(version uint64) string {
	major := version / 1000000
	minor := version / 1000 % 1000
	release := version % 1000

	return fmt.Sprintf("%d.%d.%d", major, minor, release)
}

// CollectVersions reports the versions of the running hypervisor and of the libvirt daemon.
func CollectVersions(ch chan<- prometheus.Metric, l *libvirt.Libvirt, logger *slog.Logger) {
	hypervisorVersion, err := l.ConnectGetVersion()
	if err != nil {
		logger.Error("failed to get the hypervisor version", "msg", err)
		return
	}

	libvirtdVersion, err := l.ConnectGetLibVersion()
	if err != nil {
		logger.Error("failed to get the libvirt version", "msg", err)
		return
	}

	ch <- prometheus.MustNewConstMetric(
		libvirtVersionsInfoDesc,
		prometheus.GaugeValue,
		1.0,
		formatVersion(hypervisorVersion),
		formatVersion(libvirtdVersion))
}

// CollectDomain extracts Prometheus metrics from a libvirt domain.
func CollectDomain(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var (
		rState                     uint8
		rvirCpu                    uint16
		rmaxmem, rmemory, rcputime uint64
	)
	type rDomainStatsState struct {
		rState                     uint8
		rvirCpu                    uint16
		rmaxmem, rmemory, rcputime uint64
		err                        error
	}

	chDomainStats := make(chan rDomainStatsState, 1)
	go func() {
		var data rDomainStatsState
		data.rState, data.rmaxmem, data.rmemory, data.rvirCpu, data.rcputime, data.err = l.DomainGetInfo(domain.libvirtDomain)
		chDomainStats <- data
	}()

	select {
	case res := <-chDomainStats:
		if res.err != nil {
			return res.err, false
		}

		rState = res.rState
		rvirCpu = res.rvirCpu
		rmaxmem = res.rmaxmem
		rmemory = res.rmemory
		rcputime = res.rcputime
	case <-time.After(timeout):
		return fmt.Errorf("call to DomainGetInfo has timed out"), true
	}

	promLabels := domain.labelValues(domain.metrics.labels)
	domain.collectInfo(ch)

	ch <- domain.metric(libvirtDomainState, prometheus.GaugeValue, float64(rState), append(promLabels, domainState[libvirt_schema.DomainState(rState)])...)

	ch <- domain.metric(libvirtDomainInfoMaxMemDesc, prometheus.GaugeValue, float64(rmaxmem)*1024, promLabels...)
	ch <- domain.metric(libvirtDomainInfoMemoryDesc, prometheus.GaugeValue, float64(rmemory)*1024, promLabels...)
	ch <- domain.metric(libvirtDomainInfoNrVirtCpuDesc, prometheus.GaugeValue, float64(rvirCpu), promLabels...)
	ch <- domain.metric(libvirtDomainInfoCpuTimeDesc, prometheus.CounterValue, float64(rcputime)/1e9, promLabels...)

	var isActive int32
	if isActive, err = l.DomainIsActive(domain.libvirtDomain); err != nil {
		logger.Error("failed to get active status of domain", "domain", domain.libvirtDomain.Name, "msg", err)
		return err, false
	}
	if isActive != 1 {
		logger.Debug("domain is not active, skipping", "domain", domain.libvirtDomain.Name)
		return nil, false
	}

	for _, collectFunc := range []collectFunc{CollectDomainBlockDeviceInfo, CollectDomainNetworkInfo, CollectDomainJobInfo, CollectDomainMemoryStatInfo, CollectDomainVCPUInfo} {
		if err, hasTimedOut = collectFunc(ch, l, domain, promLabels, logger, timeout); err != nil {
			logger.Error("failed to collect some domain info", "domain", domain.libvirtDomain.Name, "msg", err)
			return err, hasTimedOut
		}
	}

	return nil, false
}

func GenerateAdditionalBlockMetrics(ch chan<- prometheus.Metric, prometheusDiskLabels []string, capacity uint64, flushRequests uint64, flushTimes uint64, readTime uint64, writeTime uint64,
	capacityFound bool, flushRequestsFound bool, flushTimesFound bool, readTimeFound bool, writeTimeFound bool) {
	domain := domainMeta{metrics: defaultDomainMetrics()}
	domain.generateAdditionalBlockMetrics(ch, prometheusDiskLabels, capacity, flushRequests, flushTimes, readTime, writeTime,
		capacityFound, flushRequestsFound, flushTimesFound, readTimeFound, writeTimeFound)
}

func (domain *domainMeta) generateAdditionalBlockMetrics(ch chan<- prometheus.Metric, prometheusDiskLabels []string, capacity uint64, flushRequests uint64, flushTimes uint64, readTime uint64, writeTime uint64,
	capacityFound bool, flushRequestsFound bool, flushTimesFound bool, readTimeFound bool, writeTimeFound bool) {

	if readTimeFound {
		ch <- domain.metric(
			libvirtDomainBlockRdTotalTimeSecondsDesc,
			prometheus.CounterValue,
			float64(readTime)/1e9,
			prometheusDiskLabels...)
	}

	if writeTimeFound {
		ch <- domain.metric(
			libvirtDomainBlockWrTotalTimesDesc,
			prometheus.CounterValue,
			float64(writeTime)/1e9,
			prometheusDiskLabels...)
	}

	if flushRequestsFound {
		ch <- domain.metric(
			libvirtDomainBlockFlushReqDesc,
			prometheus.CounterValue,
			float64(flushRequests),
			prometheusDiskLabels...)
	}

	if flushTimesFound {
		ch <- domain.metric(
			libvirtDomainBlockFlushTotalTimeSecondsDesc,
			prometheus.CounterValue,
			float64(flushTimes)/1e9,
			prometheusDiskLabels...)
	}

	if capacityFound {
		ch <- domain.metric(
			libvirtDomainBlockCapacityBytesDesc,
			prometheus.GaugeValue,
			float64(capacity),
			prometheusDiskLabels...)
	}

}

func connectGetAllDomainStats(l *libvirt.Libvirt, domain domainMeta, flag libvirt.DomainStatsTypes, chRes chan<- DomainStatsRecord) {
	var data DomainStatsRecord

	data.DomainStatsRecord, data.err = l.ConnectGetAllDomainStats([]libvirt.Domain{domain.libvirtDomain}, uint32(flag), uint32(libvirt.ConnectGetAllDomainsStatsNowait))
	chRes <- data
}

func CollectAdditionalDomainBlockDeviceInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var data []libvirt.DomainStatsRecord

	chRes := make(chan DomainStatsRecord, 1)
	go connectGetAllDomainStats(l, domain, libvirt.DomainStatsBlock, chRes)

	select {
	case res := <-chRes:
		if res.err != nil {
			return res.err, false
		}
		data = res.DomainStatsRecord
	case <-time.After(timeout):
		return fmt.Errorf("call to ConnectGetAllDomainStats with DomainStatsBlock flag has timed out"), true
	}

	domainBlockStats := data[0]
	statsIndex := "no_stats"
	var capacity, flushRequests, flushTimes, readTime, writeTime uint64
	var capacityFound, flushRequestsFound, flushTimesFound, readTimeFound, writeTimeFound bool
	var prometheusDiskLabels []string
	for _, param := range domainBlockStats.Params {
		if matches := additionalBlockStatName.FindStringSubmatch(param.Field); matches != nil {
			if statsIndex != "no_stats" && statsIndex != matches[1] {
				domain.generateAdditionalBlockMetrics(ch, prometheusDiskLabels, capacity, flushRequests, flushTimes, readTime, writeTime,
					capacityFound, flushRequestsFound, flushTimesFound, readTimeFound, writeTimeFound)

				capacityFound, flushRequestsFound, flushTimesFound, readTimeFound, writeTimeFound = false, false, false, false, false
				capacity, flushRequests, flushTimes, readTime, writeTime = 0, 0, 0, 0, 0
			}
			statsIndex = matches[1]
			switch matches[2] {
			case "name":
				prometheusDiskLabels = append(promLabels, param.Value.I.(string))
			case "rd.times":
				readTime, readTimeFound = param.Value.I.(uint64), true
			case "wr.times":
				writeTime, writeTimeFound = param.Value.I.(uint64), true
			case "fl.reqs":
				flushRequests, flushRequestsFound = param.Value.I.(uint64), true
			case "fl.times":
				flushTimes, flushTimesFound = param.Value.I.(uint64), true
			case "capacity":
				capacity, capacityFound = param.Value.I.(uint64), true
			}
		}
	}
	if statsIndex != "no_stats" {
		domain.generateAdditionalBlockMetrics(
			ch, prometheusDiskLabels, capacity, flushRequests, flushTimes, readTime, writeTime,
			capacityFound, flushRequestsFound, flushTimesFound, readTimeFound, writeTimeFound,
		)
	}

	return
}

func CollectDomainBlockDeviceInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var data []libvirt.DomainStatsRecord

	chRes := make(chan DomainStatsRecord, 1)

	go connectGetAllDomainStats(l, domain, libvirt.DomainStatsBlock, chRes)

	select {
	case res := <-chRes:
		if res.err != nil {
			return res.err, false
		}
		data = res.DomainStatsRecord
	case <-time.After(timeout):
		return fmt.Errorf("call to ConnectGetAllDomainStats with DomainStatsBlock flag has timed out"), true
	}

	if len(data) == 0 {
		return fmt.Errorf("no block stats available"), false
	}

	domainStatBlock := data[0]
	for _, disk := range domain.libvirtSchema.Devices.Disks {
		if disk.Device == "cdrom" || disk.Device == "fd" {
			continue
		}
		var rRdReq, rRdBytes, rWrReq, rWrBytes uint64
		var rRdReqFound, rRdBytesFound, rWrReqFound, rWrBytesFound bool

		bdev_name := bdevNameRegex
		bdev_metrics := bdevMetricsRegex
		var bdevIdx string
		for _, param := range domainStatBlock.Params {
			switch {
			case bdev_name.MatchString(param.Field):
				// We have a match for the block device name
				match := bdev_name.FindStringSubmatch(param.Field)

				if param.Value.I.(string) == disk.Target.Device {
					bdevIdx = match[1]
				}
			case len(bdevIdx) > 0 && bdev_metrics.FindStringSubmatch(param.Field)[1] == bdevIdx:
				// We have a match for the block device index
				bdev_metric := regexp.MustCompile(fmt.Sprintf(bdevMetricRegexTemplate, bdevIdx))
				metric := bdev_metric.FindStringSubmatch(param.Field)
				switch metric[1] {
				case "rd.bytes":
					rRdBytes, rRdBytesFound = param.Value.I.(uint64), true
				case "rd.reqs":
					rRdReq, rRdReqFound = param.Value.I.(uint64), true
				case "wr.bytes":
					rWrBytes, rWrBytesFound = param.Value.I.(uint64), true
				case "wr.reqs":
					rWrReq, rWrReqFound = param.Value.I.(uint64), true
				}
			}
		}

		promDiskLabels := append(promLabels, disk.Target.Device)
		if rRdBytesFound {
			ch <- domain.metric(
				libvirtDomainBlockStatsRdBytesDesc,
				prometheus.CounterValue,
				float64(rRdBytes),
				promDiskLabels...)
		}

		if rRdReqFound {
			ch <- domain.metric(
				libvirtDomainBlockStatsRdReqDesc,
				prometheus.CounterValue,
				float64(rRdReq),
				promDiskLabels...)
		}

		if rWrBytesFound {
			ch <- domain.metric(
				libvirtDomainBlockStatsWrBytesDesc,
				prometheus.CounterValue,
				float64(rWrBytes),
				promDiskLabels...)
		}

		if rWrReqFound {
			ch <- domain.metric(
				libvirtDomainBlockStatsWrReqDesc,
				prometheus.CounterValue,
				float64(rWrReq),
				promDiskLabels...)
		}

		blkIotuneState := 0
		disabledIotuneRef := libvirt_schema.DiskIotune{}
		if disk.Iotune != disabledIotuneRef {
			blkIotuneState = 1
			if disk.Iotune.TotalBytesSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneTotalBytesSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.TotalBytesSec),
					promDiskLabels...)
			}
			if disk.Iotune.ReadBytesSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneReadBytesSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.ReadBytesSec),
					promDiskLabels...)
			}
			if disk.Iotune.WriteBytesSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneWriteBytesSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.WriteBytesSec),
					promDiskLabels...)
			}
			if disk.Iotune.TotalIopsSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneTotalIopsSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.TotalIopsSec),
					promDiskLabels...)
			}
			if disk.Iotune.ReadIopsSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneReadIopsSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.ReadIopsSec),
					promDiskLabels...)
			}
			if disk.Iotune.WriteIopsSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneWriteIopsSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.WriteIopsSec),
					promDiskLabels...)
			}
			if disk.Iotune.TotalBytesSecMax > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneTotalBytesSecMax,
					prometheus.GaugeValue,
					float64(disk.Iotune.TotalBytesSecMax),
					promDiskLabels...)
			}
			if disk.Iotune.ReadBytesSecMax > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneReadBytesSecMax,
					prometheus.GaugeValue,
					float64(disk.Iotune.ReadBytesSecMax),
					promDiskLabels...)
			}
			if disk.Iotune.WriteBytesSecMax > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneWriteBytesSecMax,
					prometheus.GaugeValue,
					float64(disk.Iotune.WriteBytesSecMax),
					promDiskLabels...)
			}
			if disk.Iotune.TotalIopsSecMax > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneTotalIopsSecMax,
					prometheus.GaugeValue,
					float64(disk.Iotune.TotalIopsSecMax),
					promDiskLabels...)
			}
			if disk.Iotune.ReadIopsSecMax > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneReadIopsSecMax,
					prometheus.GaugeValue,
					float64(disk.Iotune.ReadIopsSecMax),
					promDiskLabels...)
			}
			if disk.Iotune.WriteIopsSecMax > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneWriteIopsSecMax,
					prometheus.GaugeValue,
					float64(disk.Iotune.WriteIopsSecMax),
					promDiskLabels...)
			}
			if disk.Iotune.TotalBytesSecMaxLength > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneTotalBytesSecMaxLength,
					prometheus.GaugeValue,
					float64(disk.Iotune.TotalBytesSecMaxLength),
					promDiskLabels...)
			}
			if disk.Iotune.ReadBytesSecMaxLength > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneReadBytesSecMaxLength,
					prometheus.GaugeValue,
					float64(disk.Iotune.ReadBytesSecMaxLength),
					promDiskLabels...)
			}
			if disk.Iotune.WriteBytesSecMaxLength > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneWriteBytesSecMaxLength,
					prometheus.GaugeValue,
					float64(disk.Iotune.WriteBytesSecMaxLength),
					promDiskLabels...)
			}
			if disk.Iotune.TotalIopsSecMaxLength > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneTotalIopsSecMaxLength,
					prometheus.GaugeValue,
					float64(disk.Iotune.TotalIopsSecMaxLength),
					promDiskLabels...)
			}
			if disk.Iotune.ReadIopsSecMaxLength > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneReadIopsSecMaxLength,
					prometheus.GaugeValue,
					float64(disk.Iotune.ReadIopsSecMaxLength),
					promDiskLabels...)
			}
			if disk.Iotune.WriteIopsSecMaxLength > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneWriteIopsSecMaxLength,
					prometheus.GaugeValue,
					float64(disk.Iotune.WriteIopsSecMaxLength),
					promDiskLabels...)
			}
			if disk.Iotune.SizeIopsSec > 0 {
				ch <- domain.metric(
					libvirtDomainBlockBlkDevIotuneSizeIopsSec,
					prometheus.GaugeValue,
					float64(disk.Iotune.SizeIopsSec),
					promDiskLabels...)
			}
		}
		ch <- domain.metric(
			libvirtDomainBlockBlkDevIotuneEnabled,
			prometheus.GaugeValue,
			float64(blkIotuneState),
			promDiskLabels...)

		promDiskInfoLabels := append(promLabels, disk.Type, disk.Target.Bus, disk.Driver.Name, disk.Driver.Type, disk.Driver.Cache, disk.Driver.Discard, disk.Source.File, disk.Source.Dev, disk.Source.Protocol, disk.Target.Device, disk.Serial)
		ch <- domain.metric(
			libvirtDomainBlockStatsInfo,
			prometheus.GaugeValue,
			float64(1),
			promDiskInfoLabels...)
	}

	if err, hasTimedOut := CollectAdditionalDomainBlockDeviceInfo(ch, l, domain, promLabels, logger, timeout); err != nil {
		return err, hasTimedOut
	}

	return
}

func CollectDomainNetworkInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var data []libvirt.DomainStatsRecord

	chRes := make(chan DomainStatsRecord, 1)

	go connectGetAllDomainStats(l, domain, libvirt.DomainStatsInterface, chRes)

	select {
	case res := <-chRes:
		if res.err != nil {
			return res.err, false
		}
		data = res.DomainStatsRecord
	case <-time.After(timeout):
		return fmt.Errorf("call to ConnectGetAllDomainStats with DomainStatsInterface flag has timed out"), true
	}

	domainStatsInterface := data[0]
	for _, iface := range domain.libvirtSchema.Devices.Interfaces {
		if iface.Target.Device == "" {
			continue
		}
		var rRxBytes, rRxPackets, rRxErrs, rRxDrop, rTxBytes, rTxPackets, rTxErrs, rTxDrop uint64
		var rRxBytesFound, rRxPacketsFound, rRxErrsFound, rRxDropFound, rTxBytesFound, rTxPacketsFound, rTxErrsFound, rTxDropFound bool

		int_name := intNameRegex
		int_metrics := intMetricsRegex
		var intIdx string
		for _, param := range domainStatsInterface.Params {
			switch {
			case int_name.MatchString(param.Field):
				// We have a match for the interface name
				match := int_name.FindStringSubmatch(param.Field)

				if param.Value.I.(string) == iface.Target.Device {
					intIdx = match[1]
				}
			case len(intIdx) > 0 && int_metrics.FindStringSubmatch(param.Field)[1] == intIdx:
				// We have a match for the interface index
				int_metric := regexp.MustCompile(fmt.Sprintf(intMetricRegexTemplate, intIdx))
				metric := int_metric.FindStringSubmatch(param.Field)
				switch metric[1] {
				case "rx.bytes":
					rRxBytes, rRxBytesFound = param.Value.I.(uint64), true
				case "rx.pkts":
					rRxPackets, rRxPacketsFound = param.Value.I.(uint64), true
				case "rx.errs":
					rRxErrs, rRxErrsFound = param.Value.I.(uint64), true
				case "rx.drop":
					rRxDrop, rRxDropFound = param.Value.I.(uint64), true
				case "tx.bytes":
					rTxBytes, rTxBytesFound = param.Value.I.(uint64), true
				case "tx.pkts":
					rTxPackets, rTxPacketsFound = param.Value.I.(uint64), true
				case "tx.errs":
					rTxErrs, rTxErrsFound = param.Value.I.(uint64), true
				case "tx.drop":
					rTxDrop, rTxDropFound = param.Value.I.(uint64), true
				}
			}
		}

		promInterfaceLabels := append(promLabels, iface.Target.Device)

		if rRxBytesFound {
			ch <- domain.metric(
				libvirtDomainInterfaceRxBytesDesc,
				prometheus.CounterValue,
				float64(rRxBytes),
				promInterfaceLabels...)
		}

		if rRxPacketsFound {
			ch <- domain.metric(
				libvirtDomainInterfaceRxPacketsDesc,
				prometheus.CounterValue,
				float64(rRxPackets),
				promInterfaceLabels...)
		}

		if rRxErrsFound {
			ch <- domain.metric(
				libvirtDomainInterfaceRxErrsDesc,
				prometheus.CounterValue,
				float64(rRxErrs),
				promInterfaceLabels...)
		}

		if rRxDropFound {
			ch <- domain.metric(
				libvirtDomainInterfaceRxDropDesc,
				prometheus.CounterValue,
				float64(rRxDrop),
				promInterfaceLabels...)
		}

		if rTxBytesFound {
			ch <- domain.metric(
				libvirtDomainInterfaceTxBytesDesc,
				prometheus.CounterValue,
				float64(rTxBytes),
				promInterfaceLabels...)
		}

		if rTxPacketsFound {
			ch <- domain.metric(
				libvirtDomainInterfaceTxPacketsDesc,
				prometheus.CounterValue,
				float64(rTxPackets),
				promInterfaceLabels...)
		}

		if rTxErrsFound {
			ch <- domain.metric(
				libvirtDomainInterfaceTxErrsDesc,
				prometheus.CounterValue,
				float64(rTxErrs),
				promInterfaceLabels...)
		}

		if rTxDropFound {
			ch <- domain.metric(
				libvirtDomainInterfaceTxDropDesc,
				prometheus.CounterValue,
				float64(rTxDrop),
				promInterfaceLabels...)
		}

		promInterfaceInfoLabels := append(promLabels, iface.Type, iface.Source.Bridge, iface.Target.Device, iface.MAC.Address, iface.Model.Type, iface.MTU.Size)
		ch <- domain.metric(
			libvirtDomainInterfaceInfo,
			prometheus.GaugeValue,
			float64(1),
			promInterfaceInfoLabels...)
	}

	return
}

func CollectDomainJobInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var (
		rType int32
		rTimeElapsed, rTimeRemaining, rDataTotal, rDataProcessed, rDataRemaining, rMemTotal,
		rMemProcessed, rMemRemaining, rFileTotal, rFileProcessed, rFileRemaining uint64
	)

	type rDomainGetJobInfo struct {
		rType int32
		rTimeElapsed, rTimeRemaining, rDataTotal, rDataProcessed, rDataRemaining, rMemTotal,
		rMemProcessed, rMemRemaining, rFileTotal, rFileProcessed, rFileRemaining uint64
		err error
	}

	chDomainGetJobInfo := make(chan rDomainGetJobInfo, 1)
	go func() {
		var data rDomainGetJobInfo
		data.rType, data.rTimeElapsed, data.rTimeRemaining, data.rDataTotal, data.rDataProcessed, data.rDataRemaining,
			data.rMemTotal, data.rMemProcessed, data.rMemRemaining, data.rFileTotal, data.rFileProcessed, data.rFileRemaining, data.err = l.DomainGetJobInfo(domain.libvirtDomain)
		chDomainGetJobInfo <- data
	}()

	select {
	case res := <-chDomainGetJobInfo:

		if res.err != nil {
			libvirtErr, _ := res.err.(libvirt.Error)
			if libvirtErr.Code == 84 { // VIR_ERR_OPERATION_UNSUPPORTED (https://github.com/inovex/prometheus-libvirt-exporter/pull/77#issuecomment-2826913542)
				return nil, false
			}
			return res.err, false
		}
		rType = res.rType
		rTimeElapsed = res.rTimeElapsed
		rTimeRemaining = res.rTimeRemaining
		rDataTotal = res.rDataTotal
		rDataProcessed = res.rDataProcessed
		rDataRemaining = res.rDataRemaining
		rMemTotal = res.rMemTotal
		rMemProcessed = res.rMemProcessed
		rMemRemaining = res.rMemRemaining
		rFileTotal = res.rFileTotal
		rFileProcessed = res.rFileProcessed
		rFileRemaining = res.rFileRemaining
	case <-time.After(timeout):
		return fmt.Errorf("call to DomainGetJobInfo has timed out"), true
	}

	ch <- domain.metric(
		libvirtDomainJobTypeDesc,
		prometheus.GaugeValue,
		float64(rType),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobTimeElapsedDesc,
		prometheus.GaugeValue,
		float64(rTimeElapsed),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobTimeRemainingDesc,
		prometheus.GaugeValue,
		float64(rTimeRemaining),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobDataTotalDesc,
		prometheus.GaugeValue,
		float64(rDataTotal),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobDataProcessedDesc,
		prometheus.GaugeValue,
		float64(rDataProcessed),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobDataRemainingDesc,
		prometheus.GaugeValue,
		float64(rDataRemaining),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobMemTotalDesc,
		prometheus.GaugeValue,
		float64(rMemTotal),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobMemProcessedDesc,
		prometheus.GaugeValue,
		float64(rMemProcessed),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobMemRemainingDesc,
		prometheus.GaugeValue,
		float64(rMemRemaining),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobFileTotalDesc,
		prometheus.GaugeValue,
		float64(rFileTotal),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobFileProcessedDesc,
		prometheus.GaugeValue,
		float64(rFileProcessed),
		promLabels...)
	ch <- domain.metric(
		libvirtDomainJobFileRemainingDesc,
		prometheus.GaugeValue,
		float64(rFileRemaining),
		promLabels...)

	return
}

func CollectDomainMemoryStatInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var data []libvirt.DomainStatsRecord

	chRes := make(chan DomainStatsRecord, 1)

	go connectGetAllDomainStats(l, domain, libvirt.DomainStatsBalloon, chRes)

	select {
	case res := <-chRes:
		if res.err != nil {
			return res.err, false
		}
		data = res.DomainStatsRecord
	case <-time.After(timeout):
		return fmt.Errorf("call to ConnectGetAllDomainStats with DomainStatsBalloon flag has timed out"), true
	}

	domainStatsMemory := data[0]
	var available, usable uint64
	for _, param := range domainStatsMemory.Params {
		switch param.Field {
		case "balloon.current":
			ch <- domain.metric(
				libvirtDomainMemoryStatsCurrentBalloonBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.maximum":
			ch <- domain.metric(
				libvirtDomainMemoryStatsMaximumBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.swap_in":
			ch <- domain.metric(
				libvirtDomainMemoryStatsSwapInBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.swap_out":
			ch <- domain.metric(
				libvirtDomainMemoryStatsSwapOutBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.major_fault":
			ch <- domain.metric(
				libvirtDomainMemoryStatsMajorFaultTotalDesc,
				prometheus.CounterValue,
				float64(param.Value.I.(uint64)),
				promLabels...)
		case "balloon.minor_fault":
			ch <- domain.metric(
				libvirtDomainMemoryStatsMinorFaultTotalDesc,
				prometheus.CounterValue,
				float64(param.Value.I.(uint64)),
				promLabels...)
		case "balloon.unused":
			ch <- domain.metric(
				libvirtDomainMemoryStatsUnusedBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.available":
			available = param.Value.I.(uint64)
			ch <- domain.metric(
				libvirtDomainMemoryStatsAvailableInBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.usable":
			usable = param.Value.I.(uint64)
			ch <- domain.metric(
				libvirtDomainMemoryStatsUsableBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.last-update":
			ch <- domain.metric(
				libvirtDomainMemoryStatsLastUpdateDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)),
				promLabels...)
		case "balloon.disk_caches":
			ch <- domain.metric(
				libvirtDomainMemoryStatsDiskCachesBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		case "balloon.hugetlb_pgalloc":
			ch <- domain.metric(
				libvirtDomainMemoryStatsHugeTLBPageAllocTotalDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)),
				promLabels...)
		case "balloon.hugetlb_pgfail":
			ch <- domain.metric(
				libvirtDomainMemoryStatsHugeTLBPageFailTotalDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)),
				promLabels...)
		case "balloon.rss":
			ch <- domain.metric(
				libvirtDomainMemoryStatsRssBytesDesc,
				prometheus.GaugeValue,
				float64(param.Value.I.(uint64)*1024),
				promLabels...)
		}
	}
	ch <- domain.metric(
		libvirtDomainMemoryStatUsedPercentDesc,
		prometheus.GaugeValue,
		(float64(available)-float64(usable))/(float64(available)/float64(100)),
		promLabels...)

	return
}

func CollectDomainVCPUInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	var data []libvirt.DomainStatsRecord

	chRes := make(chan DomainStatsRecord, 1)

	go connectGetAllDomainStats(l, domain, libvirt.DomainStatsVCPU, chRes)

	select {
	case res := <-chRes:
		if res.err != nil {
			return res.err, false
		}
		data = res.DomainStatsRecord
	case <-time.After(timeout):
		return fmt.Errorf("call to ConnectGetAllDomainStats with DomainStatsVCPU flag has timed out"), true
	}

	current := regexp.MustCompile("vcpu.current")
	maximum := regexp.MustCompile("vcpu.maximum")
	vcpu_metrics := regexp.MustCompile(`vcpu\.\d+\.\w+`)
	for _, stat := range data {
		for _, param := range stat.Params {
			switch true {
			case current.MatchString(param.Field):
				metric_value := param.Value.I.(uint32)
				ch <- domain.metric(
					libvirtDomainVCPUStatsCurrent,
					prometheus.GaugeValue,
					float64(metric_value),
					promLabels...)
			case maximum.MatchString(param.Field):
				metric_value := param.Value.I.(uint32)
				ch <- domain.metric(
					libvirtDomainVCPUStatsMaximum,
					prometheus.GaugeValue,
					float64(metric_value),
					promLabels...)
			case vcpu_metrics.MatchString(param.Field):
				r := regexp.MustCompile(`vcpu\.(\d+)\.(\w+)`)
				match := r.FindStringSubmatch(param.Field)
				promVCPULabels := append(promLabels, match[1])
				switch match[2] {
				case "state":
					metric_value := param.Value.I.(int32)
					ch <- domain.metric(
						libvirtDomainVCPUStatsState,
						prometheus.GaugeValue,
						float64(metric_value),
						promVCPULabels...)
				case "time":
					metric_value := param.Value.I.(uint64)
					ch <- domain.metric(
						libvirtDomainVCPUStatsTime,
						prometheus.CounterValue,
						float64(metric_value)/1e9,
						promVCPULabels...)
				case "wait":
					metric_value := param.Value.I.(uint64)
					ch <- domain.metric(
						libvirtDomainVCPUStatsWait,
						prometheus.CounterValue,
						float64(metric_value)/1e9,
						promVCPULabels...)
				case "delay":
					metric_value := param.Value.I.(uint64)
					ch <- domain.metric(
						libvirtDomainVCPUStatsDelay,
						prometheus.CounterValue,
						float64(metric_value)/1e9,
						promVCPULabels...)
				}
			}
		}
	}

	return
}

func CollectStoragePoolInfo(ch chan<- prometheus.Metric, l *libvirt.Libvirt, pool libvirt.StoragePool, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	// Report storage pool metrics
	var (
		pState                             uint8
		pCapacity, pAllocation, pAvailable uint64
	)

	type rStoragePoolGetInfo struct {
		pState                             uint8
		pCapacity, pAllocation, pAvailable uint64
		err                                error
	}

	chrStoragePoolGetInfo := make(chan rStoragePoolGetInfo, 1)
	go func() {
		var data rStoragePoolGetInfo
		data.pState, data.pCapacity, data.pAllocation, data.pAvailable, data.err = l.StoragePoolGetInfo(pool)
		chrStoragePoolGetInfo <- data
	}()

	select {
	case res := <-chrStoragePoolGetInfo:
		if res.err != nil {
			return res.err, false
		}
		pState = res.pState
		pCapacity = res.pCapacity
		pAllocation = res.pAllocation
		pAvailable = res.pAvailable
	case <-time.After(timeout):
		return fmt.Errorf("call to StoragePoolGetInfo has timed out"), true
	}

	promLabels := []string{
		pool.Name,
	}
	ch <- prometheus.MustNewConstMetric(
		libvirtStoragePoolState,
		prometheus.GaugeValue,
		float64(pState),
		promLabels...)
	ch <- prometheus.MustNewConstMetric(
		libvirtStoragePoolCapacity,
		prometheus.GaugeValue,
		float64(pCapacity),
		promLabels...)
	ch <- prometheus.MustNewConstMetric(
		libvirtStoragePoolAllocation,
		prometheus.GaugeValue,
		float64(pAllocation),
		promLabels...)
	ch <- prometheus.MustNewConstMetric(
		libvirtStoragePoolAvailable,
		prometheus.GaugeValue,
		float64(pAvailable),
		promLabels...)

	return
}

// Describe returns metadata for all Prometheus metrics that may be exported.
func (e *LibvirtExporter) Describe(ch chan<- *prometheus.Desc) {
	ch <- libvirtUpDesc
	ch <- libvirtVersionsInfoDesc
	ch <- libvirtDomainNumbers

	for _, desc := range e.metrics.descs {
		ch <- desc
	}

	//storage pool metrics
	ch <- libvirtPoolTimedOutDesc
	ch <- libvirtStoragePoolState
	ch <- libvirtStoragePoolCapacity
	ch <- libvirtStoragePoolAllocation
	ch <- libvirtStoragePoolAvailable
}

// HealthHandler returns http 200 if libvirt is reachable, http 503 otherwise.
func (e *LibvirtExporter) HealthHandler(w http.ResponseWriter, r *http.Request) {
	dialer := dialers.NewLocal(dialers.WithSocket(e.uri), dialers.WithLocalTimeout(5*time.Second))
	l := libvirt.NewWithDialer(dialer)
	if err := l.ConnectToURI(e.driver); err != nil {
		e.logger.Error("health check: failed to connect to libvirt", "msg", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err := l.Disconnect(); err != nil {
		e.logger.Error("health check: failed to disconnect from libvirt", "msg", err)
	}
	w.WriteHeader(http.StatusOK)
}
