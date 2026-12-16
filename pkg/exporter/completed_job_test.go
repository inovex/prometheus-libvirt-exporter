package exporter

import (
	"testing"

	"github.com/digitalocean/go-libvirt"
	"github.com/stretchr/testify/assert"
)

func typedParam(field string, v interface{}) libvirt.TypedParam {
	return libvirt.TypedParam{Field: field, Value: libvirt.TypedParamValue{I: v}}
}

func TestParseCompletedJobMigration(t *testing.T) {
	// statistics as returned on the destination host after a live migration
	params := []libvirt.TypedParam{
		typedParam("operation", int32(libvirt.DomainJobOperationStrMigrationIn)),
		typedParam("time_elapsed", uint64(12345)),
		typedParam("downtime", uint64(42)),
		typedParam("downtime_net", uint64(40)),
		typedParam("memory_processed", uint64(4294967296)),
		typedParam("errmsg", "ignored"),
	}

	job, ok := parseCompletedJob(int32(libvirt.DomainJobCompleted), params)

	assert.True(t, ok)
	assert.Equal(t, completedJob{
		operation: "migration_in",
		result:    "completed",
		timesMs:   map[string]uint64{"time_elapsed": 12345, "downtime": 42, "downtime_net": 40},
	}, job)
}

func TestParseCompletedJobFailedMigration(t *testing.T) {
	params := []libvirt.TypedParam{
		typedParam("operation", int32(libvirt.DomainJobOperationStrMigrationOut)),
	}

	job, ok := parseCompletedJob(int32(libvirt.DomainJobFailed), params)

	assert.True(t, ok)
	assert.Equal(t, "migration_out", job.operation)
	assert.Equal(t, "failed", job.result)
}

func TestParseCompletedJobNoJob(t *testing.T) {
	_, ok := parseCompletedJob(int32(libvirt.DomainJobNone), nil)

	assert.False(t, ok)
}
