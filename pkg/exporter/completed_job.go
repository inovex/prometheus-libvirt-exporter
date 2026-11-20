package exporter

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/digitalocean/go-libvirt"
	"github.com/prometheus/client_golang/prometheus"
)

// Statistics of the last completed job of a domain (virDomainGetJobStats with
// VIR_DOMAIN_JOB_STATS_COMPLETED). After a live migration, the destination host
// keeps the statistics sent by the source host, until the next job of the domain.
var completedJobLabels = []string{"domain", "operation", "result"}

var (
	libvirtDomainCompletedJobInfoDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "domain_completed_job", "info"),
		"Last completed job of the domain (e.g. a live migration), its operation and result as labels.",
		completedJobLabels,
		nil)

	// typed parameters of virDomainGetJobStats, in milliseconds, exported in seconds
	libvirtDomainCompletedJobDescs = map[string]*prometheus.Desc{
		"time_elapsed": prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "domain_completed_job", "time_elapsed_seconds"),
			"Total duration of the last completed job.",
			completedJobLabels,
			nil),
		"downtime": prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "domain_completed_job", "downtime_seconds"),
			"Downtime of the domain during the last completed migration.",
			completedJobLabels,
			nil),
		"downtime_net": prometheus.NewDesc(
			prometheus.BuildFQName(namespace, "domain_completed_job", "downtime_net_seconds"),
			"Downtime of the domain during the last completed migration, without the time needed to transfer statistics between hosts.",
			completedJobLabels,
			nil),
	}
)

var jobOperationNames = map[libvirt.DomainJobOperation]string{
	libvirt.DomainJobOperationStrStart:          "start",
	libvirt.DomainJobOperationStrSave:           "save",
	libvirt.DomainJobOperationStrRestore:        "restore",
	libvirt.DomainJobOperationStrMigrationIn:    "migration_in",
	libvirt.DomainJobOperationStrMigrationOut:   "migration_out",
	libvirt.DomainJobOperationStrSnapshot:       "snapshot",
	libvirt.DomainJobOperationStrSnapshotRevert: "snapshot_revert",
	libvirt.DomainJobOperationStrDump:           "dump",
	libvirt.DomainJobOperationStrBackup:         "backup",
	libvirt.DomainJobOperationStrSnapshotDelete: "snapshot_delete",
}

var jobResultNames = map[libvirt.DomainJobType]string{
	libvirt.DomainJobCompleted: "completed",
	libvirt.DomainJobFailed:    "failed",
	libvirt.DomainJobCancelled: "cancelled",
}

type completedJob struct {
	operation string
	result    string
	timesMs   map[string]uint64
}

// parseCompletedJob reads the result of virDomainGetJobStats; ok is false when the domain has no completed job.
func parseCompletedJob(jobType int32, params []libvirt.TypedParam) (job completedJob, ok bool) {
	job.result, ok = jobResultNames[libvirt.DomainJobType(jobType)]
	if !ok {
		return job, false
	}

	job.operation = "unknown"
	job.timesMs = map[string]uint64{}
	for _, param := range params {
		if param.Field == "operation" {
			if v, isInt := param.Value.I.(int32); isInt {
				if name, found := jobOperationNames[libvirt.DomainJobOperation(v)]; found {
					job.operation = name
				}
			}
			continue
		}
		if _, exported := libvirtDomainCompletedJobDescs[param.Field]; exported {
			if v, isUint := param.Value.I.(uint64); isUint {
				job.timesMs[param.Field] = v
			}
		}
	}
	return job, true
}

// CollectDomainCompletedJobStats exports the statistics of the last completed job of a domain, e.g. a live migration.
func CollectDomainCompletedJobStats(ch chan<- prometheus.Metric, l *libvirt.Libvirt, domain domainMeta, promLabels []string, logger *slog.Logger, timeout time.Duration) (err error, hasTimedOut bool) {
	type rDomainGetJobStats struct {
		rType   int32
		rParams []libvirt.TypedParam
		err     error
	}

	chRes := make(chan rDomainGetJobStats, 1)
	go func() {
		var data rDomainGetJobStats
		// KEEP_COMPLETED: reading the completed job statistics must not discard them
		data.rType, data.rParams, data.err = l.DomainGetJobStats(domain.libvirtDomain, libvirt.DomainJobStatsCompleted|libvirt.DomainJobStatsKeepCompleted)
		chRes <- data
	}()

	var res rDomainGetJobStats
	select {
	case res = <-chRes:
	case <-time.After(timeout):
		return fmt.Errorf("call to DomainGetJobStats has timed out"), true
	}

	if res.err != nil {
		libvirtErr, _ := res.err.(libvirt.Error)
		switch libvirt.ErrorNumber(libvirtErr.Code) {
		case libvirt.ErrOperationUnsupported, libvirt.ErrNoSupport, libvirt.ErrInvalidArg:
			// driver without job statistics, or libvirt too old for the KEEP_COMPLETED flag
			return nil, false
		}
		return res.err, false
	}

	job, ok := parseCompletedJob(res.rType, res.rParams)
	if !ok {
		return nil, false
	}
	labels := []string{domain.domainName, job.operation, job.result}
	ch <- prometheus.MustNewConstMetric(libvirtDomainCompletedJobInfoDesc, prometheus.GaugeValue, 1, labels...)
	for field, ms := range job.timesMs {
		ch <- prometheus.MustNewConstMetric(libvirtDomainCompletedJobDescs[field], prometheus.GaugeValue, float64(ms)/1000, labels...)
	}
	return nil, false
}

func describeCompletedJobStats(ch chan<- *prometheus.Desc) {
	ch <- libvirtDomainCompletedJobInfoDesc
	for _, desc := range libvirtDomainCompletedJobDescs {
		ch <- desc
	}
}
