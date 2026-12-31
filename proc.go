package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const linuxClockTicks = 100.0

type procMetrics struct {
	PID         int     `json:"pid"`
	RSSKB       int64   `json:"rss_kb"`
	VmSizeKB    int64   `json:"vm_size_kb"`
	Threads     int     `json:"threads"`
	FDCount     int     `json:"fd_count"`
	UID         string  `json:"uid"`
	GID         string  `json:"gid"`
	CPUSec      float64 `json:"cpu_sec"`
	CPUPct      float64 `json:"cpu_pct"`
	UptimeSec   int64   `json:"uptime_sec"`
	cpuTicks    uint64
	sampleTime  time.Time
}

type selfMetrics struct {
	PID        int     `json:"pid"`
	RSSKB      int64   `json:"rss_kb"`
	CPUPct     float64 `json:"cpu_pct"`
	Goroutines int     `json:"goroutines"`
	UptimeSec  int64   `json:"uptime_sec"`
	Version    string  `json:"version"`
}

type systemMetrics struct {
	MemTotalKB     int64   `json:"mem_total_kb"`
	MemAvailableKB int64   `json:"mem_available_kb"`
	Load1          float64 `json:"load1"`
	Load5          float64 `json:"load5"`
	Load15         float64 `json:"load15"`
	NumCPU         int     `json:"num_cpu"`
}

func discoverNodes(confDir string) ([]string, error) {
	entries, err := os.ReadDir(confDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	seen := make(map[string]bool)
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "yamabiko-") || !strings.HasSuffix(name, ".toml") {
			continue
		}
		if strings.Contains(name, ".bak") || strings.Contains(name, ".tmp") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "yamabiko-"), ".toml")
		if !isValidNodeID(id) || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func readPidVerified(pidFile string) (int, bool) {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pidStr := strings.TrimSpace(string(b))
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return 0, false
	}
	cmdline, err := os.ReadFile(filepath.Join("/proc", pidStr, "cmdline"))
	if err != nil {
		return 0, false
	}
	if !bytes.Contains(bytes.ToLower(cmdline), []byte("yamabiko")) {
		return 0, false
	}
	return pid, true
}

type parsedProcStat struct {
	utimeTicks uint64
	stimeTicks uint64
	startTicks uint64
}

// parseProcStat extracts utime, stime, and starttime safely even when comm
// contains spaces or nested parentheses.
func parseProcStat(content string) (parsedProcStat, error) {
	idx := strings.LastIndexByte(content, ')')
	if idx < 0 || idx+1 >= len(content) {
		return parsedProcStat{}, fmt.Errorf("malformed /proc/stat line")
	}
	fields := strings.Fields(content[idx+1:])
	// After ')', fields[0] is state (field 3 in proc(5)):
	// utime = field 14 -> fields[11]
	// stime = field 15 -> fields[12]
	// starttime = field 22 -> fields[19]
	if len(fields) <= 19 {
		return parsedProcStat{}, fmt.Errorf("truncated /proc/stat fields: %d", len(fields))
	}
	utime, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return parsedProcStat{}, err
	}
	stime, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return parsedProcStat{}, err
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return parsedProcStat{}, err
	}
	return parsedProcStat{utimeTicks: utime, stimeTicks: stime, startTicks: start}, nil
}

func readSystemUptimeSec() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

func readProcMetrics(pid int) procMetrics {
	now := time.Now()
	pm := procMetrics{PID: pid, sampleTime: now}
	procDir := filepath.Join("/proc", strconv.Itoa(pid))

	if statusData, err := os.ReadFile(filepath.Join(procDir, "status")); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(statusData))
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "VmRSS:"):
				if fs := strings.Fields(line); len(fs) >= 2 {
					pm.RSSKB, _ = strconv.ParseInt(fs[1], 10, 64)
				}
			case strings.HasPrefix(line, "VmSize:"):
				if fs := strings.Fields(line); len(fs) >= 2 {
					pm.VmSizeKB, _ = strconv.ParseInt(fs[1], 10, 64)
				}
			case strings.HasPrefix(line, "Threads:"):
				if fs := strings.Fields(line); len(fs) >= 2 {
					pm.Threads, _ = strconv.Atoi(fs[1])
				}
			case strings.HasPrefix(line, "Uid:"):
				if fs := strings.Fields(line); len(fs) >= 3 {
					pm.UID = fs[2] // effective uid
				} else if len(fs) >= 2 {
					pm.UID = fs[1]
				}
			case strings.HasPrefix(line, "Gid:"):
				if fs := strings.Fields(line); len(fs) >= 3 {
					pm.GID = fs[2] // effective gid
				} else if len(fs) >= 2 {
					pm.GID = fs[1]
				}
			}
		}
	}

	if statData, err := os.ReadFile(filepath.Join(procDir, "stat")); err == nil {
		if st, err := parseProcStat(string(statData)); err == nil {
			totalTicks := st.utimeTicks + st.stimeTicks
			pm.cpuTicks = totalTicks
			pm.CPUSec = float64(totalTicks) / linuxClockTicks
			sysUp := readSystemUptimeSec()
			procStart := float64(st.startTicks) / linuxClockTicks
			if sysUp > procStart {
				pm.UptimeSec = int64(sysUp - procStart)
			}
		}
	}

	if fds, err := os.ReadDir(filepath.Join(procDir, "fd")); err == nil {
		pm.FDCount = len(fds)
	}
	return pm
}

func (s *server) readSelfMetrics() selfMetrics {
	pid := os.Getpid()
	pm := readProcMetrics(pid)
	cpuPct := s.tracker.updateSelfCPU(pid, pm.cpuTicks, pm.sampleTime)
	return selfMetrics{
		PID:        pid,
		RSSKB:      pm.RSSKB,
		CPUPct:     cpuPct,
		Goroutines: runtime.NumGoroutine(),
		UptimeSec:  int64(time.Since(s.startedAt).Seconds()),
		Version:    appVersion,
	}
}

func readSystemMetrics() systemMetrics {
	sm := systemMetrics{NumCPU: runtime.NumCPU()}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "MemTotal:") {
				if fs := strings.Fields(line); len(fs) >= 2 {
					sm.MemTotalKB, _ = strconv.ParseInt(fs[1], 10, 64)
				}
			} else if strings.HasPrefix(line, "MemAvailable:") {
				if fs := strings.Fields(line); len(fs) >= 2 {
					sm.MemAvailableKB, _ = strconv.ParseInt(fs[1], 10, 64)
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fs := strings.Fields(string(b))
		if len(fs) >= 3 {
			sm.Load1, _ = strconv.ParseFloat(fs[0], 64)
			sm.Load5, _ = strconv.ParseFloat(fs[1], 64)
			sm.Load15, _ = strconv.ParseFloat(fs[2], 64)
		}
	}
	return sm
}

func isTCPPortListening(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	wantSuffix := fmt.Sprintf(":%04X", port)
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if checkProcNetTCP(path, wantSuffix) {
			return true
		}
	}
	return false
}

func checkProcNetTCP(path, wantSuffix string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 {
			continue
		}
		// State 0A == TCP_LISTEN
		if fs[3] == "0A" && strings.HasSuffix(strings.ToUpper(fs[1]), wantSuffix) {
			return true
		}
	}
	return false
}
