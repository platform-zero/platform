// Guest-side sampler. The private, unprivileged exporter receives only the
// finished textfile, never the Podman socket, container storage or host root.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const output = "/run/p0-metrics/guest.prom"

type netStats struct{ RxBytes, TxBytes uint64 }
type stats struct {
	Name                                                       string
	CPUNano, MemUsage, MemLimit, BlockInput, BlockOutput, PIDs uint64
	Network                                                    map[string]netStats
}

// Label escaping per the Prometheus text exposition format.
func label(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}
func containers(w *bytes.Buffer, rows io.Reader) error {
	dec := json.NewDecoder(rows)
	for {
		var s stats
		err := dec.Decode(&s)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if s.Name == "" {
			return fmt.Errorf("missing Podman container name")
		}
		tags := "container=" + label(s.Name)
		fmt.Fprintf(w, "p0_container_cpu_seconds_total{%s} %.9f\n", tags, float64(s.CPUNano)/1e9)
		for _, m := range []struct {
			name  string
			value uint64
		}{
			{"memory_usage_bytes", s.MemUsage}, {"memory_limit_bytes", s.MemLimit}, {"block_read_bytes_total", s.BlockInput}, {"block_write_bytes_total", s.BlockOutput}, {"pids", s.PIDs},
		} {
			fmt.Fprintf(w, "p0_container_%s{%s} %d\n", m.name, tags, m.value)
		}
		for nic, n := range s.Network {
			fmt.Fprintf(w, "p0_container_network_receive_bytes_total{%s,device=%s} %d\np0_container_network_transmit_bytes_total{%s,device=%s} %d\n", tags, label(nic), n.RxBytes, tags, label(nic), n.TxBytes)
		}
	}
}

func host(w *bytes.Buffer) error {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, data, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(data)
		if len(f) != 16 {
			return fmt.Errorf("bad /proc/net/dev row")
		}
		for i, k := range []string{"receive", "transmit"} {
			n, err := strconv.ParseUint(f[i*8], 10, 64)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "p0_vm_network_%s_bytes_total{device=%s} %d\n", k, label(strings.TrimSpace(name)), n)
		}
	}
	// Measure the root and local block-backed mounts in the guest mount namespace.
	// Skip OCI overlay layers, pseudo filesystems and repeated bind mounts of subtrees.
	data, err = os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		a, b, ok := strings.Cut(line, " - ")
		left, right := strings.Fields(a), strings.Fields(b)
		if !ok || len(left) < 6 || len(right) < 3 {
			return fmt.Errorf("bad mountinfo row")
		}
		path := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(left[4])
		if path != "/" && (left[3] != "/" || !strings.HasPrefix(right[1], "/dev/")) {
			continue
		}
		var fs syscall.Statfs_t
		if err = syscall.Statfs(path, &fs); err != nil {
			return err
		}
		tags := "mountpoint=" + label(path) + ",fstype=" + label(right[0])
		size := uint64(fs.Bsize)
		fmt.Fprintf(w, "p0_vm_filesystem_avail_bytes{%s} %d\np0_vm_filesystem_size_bytes{%s} %d\n", tags, size*fs.Bavail, tags, size*fs.Blocks)
	}
	return nil
}

func collect() error {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	// Raw numeric counters, not Podman's rounded, human-readable stats JSON. No
	// positional container arguments: libpod enumerates the current running set.
	cmd := exec.CommandContext(ctx, "/usr/bin/podman", "--remote=false", "stats", "--no-stream", "--no-reset", "--format", "{{json .ContainerStats}}")
	cmd.Stderr = os.Stderr
	rows, err := cmd.Output()
	if err != nil {
		return err
	}
	var w bytes.Buffer
	if err = containers(&w, bytes.NewReader(rows)); err != nil {
		return err
	}
	if err = host(&w); err != nil {
		return err
	}
	fmt.Fprintf(&w, "p0_vm_snapshot_timestamp_seconds %d\n", time.Now().Unix())
	tmp, err := os.CreateTemp(filepath.Dir(output), ".sample-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(w.Bytes()); err == nil {
		err = tmp.Chmod(0644)
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), output)
}
func main() {
	if err := collect(); err != nil {
		os.Remove(output)
		log.Fatal(err)
	}
}
