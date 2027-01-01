package libvirt_schema

// Capabilities is the subset of the libvirt capabilities XML that describes the host NUMA topology.
type Capabilities struct {
	Host CapabilitiesHost `xml:"host"`
}

type CapabilitiesHost struct {
	Topology HostTopology `xml:"topology"`
}

type HostTopology struct {
	Cells []HostCell `xml:"cells>cell"`
}

type HostCell struct {
	ID   int       `xml:"id,attr"`
	CPUs []HostCPU `xml:"cpus>cpu"`
}

type HostCPU struct {
	ID int `xml:"id,attr"`
}
