package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sparklineMaxPoints = 30

var logPasswordRe = regexp.MustCompile(`(?i)(password\s*[:=]\s*)"[^"]*"`)

func unixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func tcpHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
}

type yamabikoPath struct {
	ID       int      `json:"id"`
	Active   bool     `json:"active"`
	ActiveIn bool     `json:"active_in,omitempty"`
	Dead     bool     `json:"dead"`
	RTTms    int64    `json:"rtt_ms"`
	Loss     *float64 `json:"loss,omitempty"`
	LossIn   *float64 `json:"loss_in,omitempty"`
	Sent     uint64   `json:"sent"`
	Received uint64   `json:"received"`
}

type yamabikoStats struct {
	RTTms     float64 `json:"rtt_ms"`
	MinRTTms  float64 `json:"min_rtt_ms"`
	BtlBwMbps float64 `json:"btlbw_mbps"`
	LossPct   float64 `json:"loss_pct"`
	WindowLo  int     `json:"window_lo"`
	WindowHi  int     `json:"window_hi"`
	MaxWire   int     `json:"max_wire"`
	Delivered uint64  `json:"delivered"`
	Recovered uint64  `json:"recovered"`
	BytesUp   uint64  `json:"bytes_up"`
	BytesDown uint64  `json:"bytes_down"`
	Secured   bool    `json:"secured"`
}

type yamabikoWaiting struct {
	Name    string `json:"name"`
	Problem string `json:"problem"`
}

type yamabikoPendingSettings struct {
	Restart []string `json:"restart"`
	Problem string   `json:"problem"`
}

type yamabikoStatus struct {
	Active   string                   `json:"active"`
	Version  string                   `json:"version"`
	Exits    []string                 `json:"exits"`
	Stats    *yamabikoStats           `json:"stats"`
	Paths    []yamabikoPath           `json:"paths"`
	Waiting  *yamabikoWaiting         `json:"waiting"`
	Settings *yamabikoPendingSettings `json:"settings"`
}

type yamabikoLogLine struct {
	N    uint64 `json:"n"`
	Text string `json:"text"`
}

type yamabikoLogsResp struct {
	Last  uint64            `json:"last"`
	Lines []yamabikoLogLine `json:"lines"`
}

type yamabikoFlow struct {
	ID      string `json:"id"`
	Proto   string `json:"proto"`
	App     string `json:"app,omitempty"`
	PID     uint32 `json:"pid,omitempty"`
	From    string `json:"from,omitempty"`
	Name    string `json:"name,omitempty"`
	Site    string `json:"site,omitempty"`
	Addr    string `json:"addr"`
	Exit    string `json:"exit,omitempty"`
	Lane    string `json:"lane,omitempty"`
	By      string `json:"by,omitempty"`
	Refused bool   `json:"refused,omitempty"`
	Counted bool   `json:"counted"`
	Up      uint64 `json:"up"`
	Down    uint64 `json:"down"`
	AgeMS   int64  `json:"age_ms"`
	IdleMS  int64  `json:"idle_ms"`
	Problem string `json:"problem,omitempty"`
}

func doControlGET(sockPath, ctrlAddr, path string, timeout time.Duration) ([]byte, string, error) {
	if sockPath != "" {
		if fi, err := os.Stat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
			cli := unixHTTPClient(sockPath, timeout)
			resp, err := cli.Get("http://unix" + path)
			if err == nil {
				defer resp.Body.Close()
				b, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
				if rerr == nil && resp.StatusCode == http.StatusOK {
					return b, "unix", nil
				}
				if rerr == nil && resp.StatusCode != http.StatusOK {
					return nil, "unix", fmt.Errorf("unix %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
				}
			}
		}
	}
	if ctrlAddr != "" && !strings.HasPrefix(ctrlAddr, "unix:") {
		cli := tcpHTTPClient(timeout)
		resp, err := cli.Get("http://" + ctrlAddr + path)
		if err != nil {
			return nil, "tcp", err
		}
		defer resp.Body.Close()
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if rerr != nil {
			return nil, "tcp", rerr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, "tcp", fmt.Errorf("tcp %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return b, "tcp", nil
	}
	return nil, "", fmt.Errorf("no reachable control endpoint")
}

func fetchYamabikoStatus(sockPath, ctrlAddr string) (*yamabikoStatus, string, error) {
	b, via, err := doControlGET(sockPath, ctrlAddr, "/status", 1500*time.Millisecond)
	if err != nil {
		return nil, via, err
	}
	var st yamabikoStatus
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, via, err
	}
	return &st, via, nil
}

func fetchYamabikoFlows(sockPath, ctrlAddr string) ([]yamabikoFlow, string, error) {
	b, via, err := doControlGET(sockPath, ctrlAddr, "/flows", 6*time.Second)
	if err != nil {
		return nil, via, err
	}
	var wrap struct {
		Flows []yamabikoFlow `json:"flows"`
	}
	if err := json.Unmarshal(b, &wrap); err != nil {
		return nil, via, err
	}
	if wrap.Flows == nil {
		wrap.Flows = []yamabikoFlow{}
	}
	return wrap.Flows, via, nil
}

func sanitizeLogText(s string) string {
	return logPasswordRe.ReplaceAllString(s, `${1}"***REDACTED***"`)
}

func fetchYamabikoLogs(sockPath, logFile string, limit int) ([]yamabikoLogLine, string, error) {
	if limit <= 0 {
		limit = 120
	}
	if limit > 500 {
		limit = 500
	}
	if sockPath != "" {
		if b, via, err := doControlGET(sockPath, "", "/logs", 1500*time.Millisecond); err == nil {
			var lr yamabikoLogsResp
			if jerr := json.Unmarshal(b, &lr); jerr == nil {
				lines := lr.Lines
				if len(lines) > limit {
					lines = lines[len(lines)-limit:]
				}
				for i := range lines {
					lines[i].Text = sanitizeLogText(lines[i].Text)
				}
				if lines == nil {
					lines = []yamabikoLogLine{}
				}
				return lines, via, nil
			}
		}
	}
	lines, err := tailLogFile(logFile, limit)
	if err != nil {
		if os.IsNotExist(err) {
			return []yamabikoLogLine{}, "none", nil
		}
		return nil, "file", err
	}
	return lines, "file", nil
}

func tailLogFile(path string, limit int) ([]yamabikoLogLine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const maxRead = 256 * 1024
	if fi.Size() > maxRead {
		_, _ = f.Seek(fi.Size()-maxRead, io.SeekStart)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return nil, err
	}
	rawLines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if fi.Size() > maxRead && len(rawLines) > 1 {
		rawLines = rawLines[1:] // drop possibly truncated first line
	}
	if len(rawLines) == 1 && rawLines[0] == "" {
		return []yamabikoLogLine{}, nil
	}
	startIdx := 0
	if len(rawLines) > limit {
		startIdx = len(rawLines) - limit
	}
	out := make([]yamabikoLogLine, 0, len(rawLines)-startIdx)
	for i := startIdx; i < len(rawLines); i++ {
		out = append(out, yamabikoLogLine{
			N:    uint64(i + 1),
			Text: sanitizeLogText(strings.TrimRight(rawLines[i], "\r")),
		})
	}
	return out, nil
}

// sparkPoint stores one sample for the inline SVG sparkline.
type sparkPoint struct {
	T    int64   `json:"t"`
	Up   float64 `json:"up"`
	Down float64 `json:"down"`
	RTT  float64 `json:"rtt"`
}

type nodeSample struct {
	pid        int
	cpuTicks   uint64
	cpuTime    time.Time
	lastCPUPct float64

	bytesUp     uint64
	bytesDown   uint64
	netTime     time.Time
	lastUpBps   float64
	lastDownBps float64

	history []sparkPoint
}

type telemetryTracker struct {
	mu           sync.Mutex
	nodes        map[string]*nodeSample
	selfPID      int
	selfTicks    uint64
	selfTime     time.Time
	selfLastPct  float64
}

func newTelemetryTracker() *telemetryTracker {
	return &telemetryTracker{nodes: make(map[string]*nodeSample)}
}

func (t *telemetryTracker) updateSelfCPU(pid int, ticks uint64, at time.Time) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.selfPID == pid && !t.selfTime.IsZero() {
		dt := at.Sub(t.selfTime).Seconds()
		if dt >= 0.3 {
			if ticks >= t.selfTicks {
				pct := (float64(ticks-t.selfTicks) / linuxClockTicks) / dt * 100.0
				if pct < 0 {
					pct = 0
				}
				t.selfLastPct = pct
			} else {
				t.selfLastPct = 0
			}
			t.selfTicks = ticks
			t.selfTime = at
		}
		return t.selfLastPct
	}
	t.selfPID = pid
	t.selfTicks = ticks
	t.selfTime = at
	t.selfLastPct = 0
	return 0
}

func (t *telemetryTracker) updateNodeCPU(id string, pid int, ticks uint64, at time.Time) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.getOrCreate(id)
	if s.pid == pid && !s.cpuTime.IsZero() {
		dt := at.Sub(s.cpuTime).Seconds()
		if dt >= 0.3 {
			if ticks >= s.cpuTicks {
				pct := (float64(ticks-s.cpuTicks) / linuxClockTicks) / dt * 100.0
				if pct < 0 {
					pct = 0
				}
				s.lastCPUPct = pct
			} else {
				s.lastCPUPct = 0
			}
			s.cpuTicks = ticks
			s.cpuTime = at
		}
		return s.lastCPUPct
	}
	s.pid = pid
	s.cpuTicks = ticks
	s.cpuTime = at
	s.lastCPUPct = 0
	return 0
}

func (t *telemetryTracker) updateNodeNet(id string, bytesUp, bytesDown uint64, rtt float64, at time.Time) (upBps, downBps float64, history []sparkPoint) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.getOrCreate(id)
	if !s.netTime.IsZero() {
		dt := at.Sub(s.netTime).Seconds()
		if dt >= 0.4 {
			if bytesUp >= s.bytesUp && bytesDown >= s.bytesDown {
				s.lastUpBps = float64(bytesUp-s.bytesUp) / dt
				s.lastDownBps = float64(bytesDown-s.bytesDown) / dt
			} else {
				// Counters reset after restart.
				s.lastUpBps = 0
				s.lastDownBps = 0
				s.history = nil
			}
			s.bytesUp = bytesUp
			s.bytesDown = bytesDown
			s.netTime = at
			s.history = append(s.history, sparkPoint{
				T:    at.Unix(),
				Up:   s.lastUpBps,
				Down: s.lastDownBps,
				RTT:  rtt,
			})
			if len(s.history) > sparklineMaxPoints {
				s.history = append([]sparkPoint(nil), s.history[len(s.history)-sparklineMaxPoints:]...)
			}
		}
	} else {
		s.bytesUp = bytesUp
		s.bytesDown = bytesDown
		s.netTime = at
		s.lastUpBps = 0
		s.lastDownBps = 0
		s.history = []sparkPoint{{T: at.Unix(), Up: 0, Down: 0, RTT: rtt}}
	}
	histCopy := make([]sparkPoint, len(s.history))
	copy(histCopy, s.history)
	return s.lastUpBps, s.lastDownBps, histCopy
}

func (t *telemetryTracker) resetNode(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.nodes, id)
}

func (t *telemetryTracker) getHistory(id string) []sparkPoint {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.nodes[id]
	if !ok || len(s.history) == 0 {
		return []sparkPoint{}
	}
	out := make([]sparkPoint, len(s.history))
	copy(out, s.history)
	return out
}

func (t *telemetryTracker) getOrCreate(id string) *nodeSample {
	s, ok := t.nodes[id]
	if !ok {
		s = &nodeSample{}
		t.nodes[id] = s
	}
	return s
}

type clashNameCache struct {
	path    string
	mu      sync.Mutex
	modTime time.Time
	size    int64
	names   map[int]string
}

func newClashNameCache(path string) *clashNameCache {
	return &clashNameCache{path: path, names: map[int]string{}}
}

func (c *clashNameCache) lookup(port int) string {
	if port <= 0 || c.path == "" {
		return ""
	}
	fi, err := os.Stat(c.path)
	if err != nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !fi.ModTime().Equal(c.modTime) || fi.Size() != c.size {
		if parsed, err := parseClashProxyNames(c.path); err == nil {
			c.names = parsed
			c.modTime = fi.ModTime()
			c.size = fi.Size()
		}
	}
	return c.names[port]
}

// parseClashProxyNames maps local loopback SOCKS5 proxy ports in Surfing's
// clash/config.yaml to their exact Clash proxy display names.
func parseClashProxyNames(path string) (map[int]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	type proxyEntry struct {
		name   string
		ptype  string
		server string
		port   int
	}
	result := make(map[int]string)
	flush := func(p proxyEntry) {
		if p.name == "" || p.port <= 0 {
			return
		}
		if strings.EqualFold(p.ptype, "socks5") && (p.server == "127.0.0.1" || p.server == "localhost") {
			result[p.port] = p.name
		}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	inProxies := false
	var cur proxyEntry

	parseVal := func(line string) (string, string, bool) {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return "", "", false
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		return k, v, true
	}

	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !inProxies {
			if strings.HasPrefix(raw, "proxies:") {
				inProxies = true
			}
			continue
		}
		// Exit proxies section on next top-level YAML key.
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") && !strings.HasPrefix(raw, "-") {
			flush(cur)
			break
		}
		if strings.HasPrefix(trimmed, "- ") {
			flush(cur)
			cur = proxyEntry{}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if k, v, ok := parseVal(rest); ok {
				switch k {
				case "name":
					cur.name = v
				case "type":
					cur.ptype = v
				case "server":
					cur.server = v
				case "port":
					cur.port, _ = strconv.Atoi(v)
				}
			}
			continue
		}
		if k, v, ok := parseVal(trimmed); ok {
			switch k {
			case "name":
				cur.name = v
			case "type":
				cur.ptype = v
			case "server":
				cur.server = v
			case "port":
				cur.port, _ = strconv.Atoi(v)
			}
		}
	}
	flush(cur)
	return result, sc.Err()
}

// Helper for reading simple string keys or host:port values from yamabiko TOML without parsing secrets.
func parseTOMLStringKey(path, key string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "" && !strings.HasPrefix(key, section+".") {
			continue
		}
		wantKey := key
		if section != "" {
			wantKey = strings.TrimPrefix(key, section+".")
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != wantKey {
			continue
		}
		v = stripTOMLComment(strings.TrimSpace(v))
		if uq, err := strconv.Unquote(v); err == nil {
			return uq
		}
		if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			return v[1 : len(v)-1]
		}
		return v
	}
	return ""
}

func stripTOMLComment(v string) string {
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && ch == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '#' {
			return strings.TrimSpace(v[:i])
		}
	}
	return strings.TrimSpace(v)
}

func parsePortFromAddr(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return p
}

func parseTOMLExitsSummary(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "exits" {
			continue
		}
		v = stripTOMLComment(strings.TrimSpace(v))
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			inner := v[1 : len(v)-1]
			var out []string
			for _, part := range strings.Split(inner, ",") {
				p := strings.TrimSpace(part)
				if uq, err := strconv.Unquote(p); err == nil {
					p = uq
				} else if len(p) >= 2 && p[0] == '\'' && p[len(p)-1] == '\'' {
					p = p[1 : len(p)-1]
				}
				if p != "" {
					out = append(out, p)
				}
			}
			return out
		}
	}
	return nil
}
