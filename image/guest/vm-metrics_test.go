package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestContainerSnapshot(t *testing.T) {
	const first = `{"Name":"org-first","CPUNano":1500000000,"MemUsage":8172000,"MemLimit":9000000,"BlockInput":42,"BlockOutput":91,"PIDs":3,"Network":{"mesh0":{"RxBytes":12,"TxBytes":24}}}`
	const second = `{"Name":"not-a-graph-service","PIDs":1}`
	var buf bytes.Buffer
	if err := containers(&buf, strings.NewReader(first+"\n"+second)); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{`p0_container_cpu_seconds_total{container="org-first"} 1.500000000`, `p0_container_memory_usage_bytes{container="org-first"} 8172000`, `p0_container_block_read_bytes_total{container="org-first"} 42`, `p0_container_network_transmit_bytes_total{container="org-first",device="mesh0"} 24`, `p0_container_pids{container="not-a-graph-service"} 1`} {
		if !strings.Contains(buf.String(), line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
	buf.Reset()
	if err := containers(&buf, strings.NewReader(second)); err != nil || strings.Contains(buf.String(), "org-first") {
		t.Fatal("snapshot retained exited container", err)
	}
	buf.Reset()
	if err := containers(&buf, strings.NewReader("")); err != nil || buf.Len() != 0 {
		t.Fatal("empty inventory", err)
	}
	for _, row := range []string{`{"MemUsage":500}`, `{`, `{"Name":"c","MemUsage":"8MB"}`} {
		if containers(&buf, strings.NewReader(row)) == nil {
			t.Errorf("accepted invalid stats: %s", row)
		}
	}
}
