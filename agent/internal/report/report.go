package report

import (
	"context"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var incusSocketCandidates = []string{
	"/var/lib/incus/unix.socket",
	"/var/snap/incus/common/lxd/unix.socket",
	"/var/lib/lxd/unix.socket",
}

func HeartbeatPayload(ctx context.Context, version string, heartbeatIntervalSeconds int) map[string]any {
	return map[string]any{
		"version":      version,
		"capabilities": []any{"heartbeat", "heartbeat-fallback-v1", "heartbeat-diagnostics-v1", "public-address-watch-v1", "maintenance-coordination-v2", "report", "host-metrics", "instance-status", "traffic-counters", "ingress-port-protocol-v1", "dedicated-ipv6-v1", "abuse-policy-v1", "abuse-speedtest-v1", "guest-network-protection-v1", "host-provisioning-tools-v1", "incus-sysinfo-compat-v1", "incus-compat-baseline-v1", "host-service-security-v1", "legacy-apk-world-v1"},
		"runtime": map[string]any{
			"goos":   runtime.GOOS,
			"goarch": runtime.GOARCH,
		},
		"incus":     detectIncus(),
		"instances": collectIncusInstanceReport(ctx),
		"resources": collectResources(),
		"metrics":   collectMetrics(heartbeatIntervalSeconds),
	}
}

func collectResources() map[string]any {
	resources := map[string]any{
		"cpuTotal": runtime.NumCPU(),
	}
	if cpuUsagePercent := readCPUUsagePercent(); cpuUsagePercent >= 0 {
		resources["cpuUsagePercent"] = cpuUsagePercent
	}
	for key, value := range readMemoryStats() {
		resources[key] = value
	}
	for key, value := range readDiskStats("/") {
		resources[key] = value
	}
	if processCount := readProcessCount(); processCount >= 0 {
		resources["processCount"] = processCount
	}
	return resources
}

func collectMetrics(heartbeatIntervalSeconds int) map[string]any {
	switch {
	case heartbeatIntervalSeconds <= 0:
		heartbeatIntervalSeconds = 60
	case heartbeatIntervalSeconds < 30:
		heartbeatIntervalSeconds = 30
	case heartbeatIntervalSeconds > 3600:
		heartbeatIntervalSeconds = 3600
	}

	metrics := map[string]any{
		"reportedAt":               time.Now().UTC().Format(time.RFC3339),
		"heartbeatIntervalSeconds": heartbeatIntervalSeconds,
	}
	if uptimeSeconds := readUptimeSeconds(); uptimeSeconds > 0 {
		metrics["uptimeSeconds"] = uptimeSeconds
	}
	if bootID := readBootID(); bootID != "" {
		metrics["bootId"] = bootID
	}
	for key, value := range readLoadAverage() {
		metrics[key] = value
	}
	return metrics
}

var bootIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)

func readBootID() string {
	value, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(value) > 64 {
		return ""
	}
	return parseBootID(string(value))
}

func parseBootID(value string) string {
	value = strings.TrimSpace(value)
	if !bootIDPattern.MatchString(value) {
		return ""
	}
	return value
}

func detectIncus() map[string]any {
	socketPath, ok := detectIncusSocket()
	if ok {
		return map[string]any{
			"available": true,
			"socket":    socketPath,
		}
	}
	return map[string]any{
		"available": false,
		"socket":    "",
	}
}

func detectIncusSocket() (string, bool) {
	for _, socketPath := range incusSocketCandidates {
		if info, err := os.Stat(socketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			return socketPath, true
		}
	}
	return "", false
}

type cpuStat struct {
	idle  uint64
	total uint64
}

func readCPUUsagePercent() float64 {
	before, ok := readCPUStat()
	if !ok {
		return -1
	}
	time.Sleep(200 * time.Millisecond)
	after, ok := readCPUStat()
	if !ok {
		return -1
	}

	return cpuUsagePercent(before, after)
}

func cpuUsagePercent(before, after cpuStat) float64 {
	// Counters can move backwards after a reset or CPU hotplug. Do not let
	// unsigned subtraction turn an invalid observation into plausible usage.
	if after.total < before.total || after.idle < before.idle {
		return -1
	}
	totalDelta := after.total - before.total
	idleDelta := after.idle - before.idle
	if totalDelta == 0 || idleDelta > totalDelta {
		return -1
	}

	return roundPercent(float64(totalDelta-idleDelta) / float64(totalDelta) * 100)
}

func readCPUStat() (cpuStat, bool) {
	content, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuStat{}, false
	}
	for _, line := range strings.Split(string(content), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		return parseCPUStatLine(line)
	}
	return cpuStat{}, false
}

func parseCPUStatLine(line string) (cpuStat, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuStat{}, false
	}
	values := make([]uint64, 0, 8)
	for _, field := range fields[1:] {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return cpuStat{}, false
		}
		values = append(values, value)
	}
	// /proc/stat guest and guest_nice are already included in user and nice.
	// Include later unknown fields only when their accounting is understood.
	var total uint64
	count := len(values)
	if count > 8 {
		count = 8
	}
	for _, value := range values[:count] {
		if total > ^uint64(0)-value {
			return cpuStat{}, false
		}
		total += value
	}
	idle := values[3]
	if len(values) > 4 {
		if idle > ^uint64(0)-values[4] {
			return cpuStat{}, false
		}
		idle += values[4]
	}
	return cpuStat{idle: idle, total: total}, true
}

func readMemoryStats() map[string]any {
	meminfo := readMeminfoKB()
	stats := map[string]any{}
	memTotal := meminfo["MemTotal"]
	memAvailable := meminfo["MemAvailable"]
	if memTotal > 0 {
		memUsed := memTotal - memAvailable
		if memUsed < 0 {
			memUsed = 0
		}
		stats["memoryTotalMb"] = memTotal / 1024
		stats["memoryAvailableMb"] = memAvailable / 1024
		stats["memoryUsedMb"] = memUsed / 1024
		stats["memoryUsagePercent"] = roundPercent(float64(memUsed) / float64(memTotal) * 100)
	}

	swapTotal := meminfo["SwapTotal"]
	swapFree := meminfo["SwapFree"]
	if swapTotal > 0 {
		swapUsed := swapTotal - swapFree
		if swapUsed < 0 {
			swapUsed = 0
		}
		stats["swapTotalMb"] = swapTotal / 1024
		stats["swapUsedMb"] = swapUsed / 1024
		stats["swapUsagePercent"] = roundPercent(float64(swapUsed) / float64(swapTotal) * 100)
	} else {
		stats["swapTotalMb"] = int64(0)
		stats["swapUsedMb"] = int64(0)
		stats["swapUsagePercent"] = float64(0)
	}

	return stats
}

func readMeminfoKB() map[string]int64 {
	content, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return map[string]int64{}
	}

	values := map[string]int64{}
	for _, line := range strings.Split(string(content), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		values[key] = kb
	}
	return values
}

func readLoadAverage() map[string]any {
	content, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return map[string]any{}
	}
	fields := strings.Fields(string(content))
	if len(fields) < 3 {
		return map[string]any{}
	}

	loads := map[string]any{}
	keys := []string{"load1", "load5", "load15"}
	for index, key := range keys {
		value, err := strconv.ParseFloat(fields[index], 64)
		if err == nil {
			loads[key] = value
		}
	}
	return loads
}

func readProcessCount() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return -1
	}
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err == nil {
			count++
		}
	}
	return count
}

func readUptimeSeconds() int64 {
	content, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(content))
	if len(fields) == 0 {
		return 0
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int64(value)
}

func roundPercent(value float64) float64 {
	return float64(int(value*10+0.5)) / 10
}
