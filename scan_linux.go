package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type binding struct {
	Network   string
	Port      int
	Addresses []string
	Processes []string
}

func (b binding) Key() string { return portKey(b.Network, b.Port) }

func portKey(network string, port int) string { return network + ":" + strconv.Itoa(port) }

var processName = regexp.MustCompile(`"([^"\r\n]+)",pid=`)

func parseSockets(output string) ([]binding, error) {
	byPort := map[string]*binding{}
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 || (fields[0] != "tcp" && fields[0] != "udp") {
			return nil, fmt.Errorf("unexpected ss output")
		}
		address, value, err := net.SplitHostPort(fields[4])
		port, portErr := strconv.Atoi(value)
		if err != nil || portErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("unexpected local socket address")
		}
		key := portKey(fields[0], port)
		b := byPort[key]
		if b == nil {
			b = &binding{Network: fields[0], Port: port}
			byPort[key] = b
		}
		if !slices.Contains(b.Addresses, address) {
			b.Addresses = append(b.Addresses, address)
		}
		for _, match := range processName.FindAllStringSubmatch(line, -1) {
			if !slices.Contains(b.Processes, match[1]) {
				b.Processes = append(b.Processes, match[1])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	result := make([]binding, 0, len(byPort))
	for _, b := range byPort {
		slices.Sort(b.Addresses)
		slices.Sort(b.Processes)
		result = append(result, *b)
	}
	slices.SortFunc(result, func(a, b binding) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Network, b.Network)
	})
	return result, nil
}

type machineStats struct {
	CPU, Memory, Disk, Uptime string
}

type snapshot struct {
	At       time.Time
	Stats    machineStats
	Bindings []binding
	Stale    bool
}

type inventory struct {
	mu      sync.RWMutex
	current snapshot
}

func (i *inventory) get() snapshot {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.current
}

func (i *inventory) run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	previous, hasPrevious := cpuCounters()
	for {
		cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cmd := exec.CommandContext(cmdCtx, "ss", "-H", "-O", "-lntup")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		cancel()
		var ports []binding
		if err == nil {
			ports, err = parseSockets(string(out))
		}
		cpu, ok := cpuCounters()
		stats := readStats()
		if ok && hasPrevious && cpu.total > previous.total && cpu.idle >= previous.idle && cpu.idle-previous.idle <= cpu.total-previous.total {
			stats.CPU = fmt.Sprintf("%.0f%%", 100*(1-float64(cpu.idle-previous.idle)/float64(cpu.total-previous.total)))
		}
		previous, hasPrevious = cpu, ok
		i.mu.Lock()
		if err == nil {
			i.current = snapshot{At: time.Now(), Stats: stats, Bindings: ports}
		} else {
			i.current.Stale = true
		}
		i.mu.Unlock()
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

type cpuTime struct{ total, idle uint64 }

func cpuCounters() (cpuTime, bool) {
	data, err := os.ReadFile("/proc/stat")
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if err != nil || len(fields) < 9 || fields[0] != "cpu" {
		return cpuTime{}, false
	}
	var c cpuTime
	for i, field := range fields[1:9] {
		v, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return cpuTime{}, false
		}
		c.total += v
		if i == 3 || i == 4 {
			c.idle += v
		}
	}
	return c, true
}

func readStats() machineStats {
	m := machineStats{CPU: "—", Memory: "—", Disk: "—", Uptime: "—"}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		values := map[string]uint64{}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					values[fields[0]] = v
				}
			}
		}
		available, ok := values["MemAvailable:"]
		if total := values["MemTotal:"]; ok && total > 0 && available <= total {
			m.Memory = fmt.Sprintf("%.0f%%", 100*float64(total-available)/float64(total))
		}
	}
	var disk unix.Statfs_t
	if unix.Statfs("/", &disk) == nil && disk.Blocks > 0 && disk.Bfree <= disk.Blocks {
		used := disk.Blocks - disk.Bfree
		if total := used + disk.Bavail; total > 0 {
			m.Disk = fmt.Sprintf("%.0f%%", 100*float64(used)/float64(total))
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				minutes := int64(seconds) / 60
				m.Uptime = fmt.Sprintf("%dd %02dh %02dm", minutes/1440, minutes/60%24, minutes%60)
			}
		}
	}
	return m
}
