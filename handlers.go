package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type nodeTelemetry struct {
	ID            string            `json:"id"`
	DisplayName   string            `json:"display_name"`
	State         string            `json:"state"` // running | waiting | error | stopped
	Running       bool              `json:"running"`
	SocksListen   string            `json:"socks_listen"`
	SocksPort     int               `json:"socks_port"`
	SocksOK       bool              `json:"socks_ok"`
	ControlAddr   string            `json:"control_addr"`
	ControlVia    string            `json:"control_via"`
	SocketReady   bool              `json:"socket_ready"`
	Endpoint      string            `json:"endpoint"`
	ActiveExit    string            `json:"active_exit"`
	Version       string            `json:"version"`
	Transport     string            `json:"transport"`
	Look          string            `json:"look"`
	ConfigPaths   int               `json:"config_paths"`
	MaxRate       string            `json:"max_rate"`
	FECEnabled    bool              `json:"fec_enabled"`
	CCEnabled     bool              `json:"cc_enabled"`
	ObfsEnabled   bool              `json:"obfs_enabled"`
	Proc          *procMetrics      `json:"proc,omitempty"`
	Stats         *yamabikoStats    `json:"stats,omitempty"`
	Paths         []yamabikoPath    `json:"paths,omitempty"`
	Waiting       *yamabikoWaiting  `json:"waiting,omitempty"`
	PendingRestart []string         `json:"pending_restart,omitempty"`
	PendingProblem string           `json:"pending_problem,omitempty"`
	UpBps         float64           `json:"up_bps"`
	DownBps       float64           `json:"down_bps"`
	History       []sparkPoint      `json:"history"`
	MemLimitBytes int64             `json:"mem_limit_bytes"`
	Error         string            `json:"error,omitempty"`
}

type overviewSummary struct {
	Total       int     `json:"total"`
	Running     int     `json:"running"`
	Waiting     int     `json:"waiting"`
	Error       int     `json:"error"`
	Stopped     int     `json:"stopped"`
	TotalUpBps  float64 `json:"total_up_bps"`
	TotalDownBps float64 `json:"total_down_bps"`
	TotalRSSKB  int64   `json:"total_rss_kb"`
	TotalCPUPct float64 `json:"total_cpu_pct"`
}

type overviewResponse struct {
	Timestamp int64           `json:"timestamp"`
	Summary   overviewSummary `json:"summary"`
	Panel     selfMetrics     `json:"panel"`
	System    systemMetrics   `json:"system"`
	Settings  globalSettings  `json:"settings"`
	Nodes     []nodeTelemetry `json:"nodes"`
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /{$}", s.handleIndex)
	assetFS := http.StripPrefix("/assets/", http.FileServer(http.FS(s.staticFS)))
	mux.Handle("GET /assets/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		assetFS.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("POST /api/all/action", s.handleAllAction)
	mux.HandleFunc("POST /api/nodes/{id}/action", s.handleNodeAction)
	mux.HandleFunc("GET /api/nodes/{id}/config", s.handleGetNodeConfig)
	mux.HandleFunc("POST /api/nodes/{id}/config", s.handleSaveNodeConfig)
	mux.HandleFunc("GET /api/nodes/{id}/flows", s.handleNodeFlows)
	mux.HandleFunc("GET /api/nodes/{id}/logs", s.handleNodeLogs)
	mux.HandleFunc("GET /api/panel/logs", s.handlePanelLogs)
	mux.HandleFunc("GET /api/settings/global", s.handleGetGlobalSettings)
	mux.HandleFunc("POST /api/settings/global", s.handleSaveGlobalSettings)
	return s.withSecurity(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func (s *server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	body := bytes.ReplaceAll(s.indexHTML, []byte("{{CSRF_TOKEN}}"), []byte(s.csrfToken))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *server) collectOverview(includeNoop bool) overviewResponse {
	_ = includeNoop
	now := time.Now()
	gs := s.readGlobalSettings()
	memLimitBytes := parseMemLimitBytes(gs.GoMemLimit)
	ids, _ := discoverNodes(s.cfg.ConfDir)

	nodes := make([]nodeTelemetry, len(ids))
	var sum overviewSummary
	sum.Total = len(ids)

	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(idx int, nodeID string) {
			defer wg.Done()
			confPath, sockPath, pidFile, _ := s.nodePaths(nodeID)
			socksListen := parseTOMLStringKey(confPath, "socks-listen")
			socksPort := parsePortFromAddr(socksListen)
			ctrlAddr := parseTOMLStringKey(confPath, "control")
			exits := parseTOMLExitsSummary(confPath)
			endpoint := ""
			if len(exits) > 0 {
				endpoint = exits[0]
				if _, addr, ok := strings.Cut(endpoint, "="); ok {
					endpoint = strings.TrimSpace(addr)
				}
			}
			displayName := s.clashCache.lookup(socksPort)
			if displayName == "" {
				displayName = nodeID
			}
			look := parseTOMLStringKey(confPath, "look")
			if look == "" {
				look = "none"
			}
			cfgPaths, _ := strconv.Atoi(parseTOMLStringKey(confPath, "paths"))
			if cfgPaths < 1 {
				cfgPaths = 1
			}
			nt := nodeTelemetry{
				ID:            nodeID,
				DisplayName:   displayName,
				State:         "stopped",
				SocksListen:   socksListen,
				SocksPort:     socksPort,
				ControlAddr:   ctrlAddr,
				Endpoint:      endpoint,
				Transport:     parseTOMLStringKey(confPath, "transport"),
				Look:          look,
				ConfigPaths:   cfgPaths,
				MaxRate:       parseTOMLStringKey(confPath, "max-rate"),
				FECEnabled:    strings.EqualFold(parseTOMLStringKey(confPath, "fec.enabled"), "true"),
				CCEnabled:     strings.EqualFold(parseTOMLStringKey(confPath, "cc.enabled"), "true"),
				ObfsEnabled:   strings.EqualFold(parseTOMLStringKey(confPath, "obfs.enabled"), "true"),
				MemLimitBytes: memLimitBytes,
				History:       s.tracker.getHistory(nodeID),
			}
			if nt.Transport == "" {
				nt.Transport = "udp"
			}
			if fi, err := os.Stat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
				nt.SocketReady = true
			}
			if pid, alive := readPidVerified(pidFile); alive {
				nt.Running = true
				pm := readProcMetrics(pid)
				pm.CPUPct = s.tracker.updateNodeCPU(nodeID, pid, pm.cpuTicks, pm.sampleTime)
				nt.Proc = &pm
				nt.SocksOK = isTCPPortListening(socksPort)

				st, via, err := fetchYamabikoStatus(sockPath, ctrlAddr)
				nt.ControlVia = via
				if err != nil {
					nt.Error = err.Error()
					if nt.SocksOK {
						nt.State = "running"
					} else {
						nt.State = "error"
					}
				} else {
					nt.ActiveExit = st.Active
					nt.Version = st.Version
					nt.Stats = st.Stats
					nt.Paths = st.Paths
					nt.Waiting = st.Waiting
					if st.Settings != nil {
						nt.PendingRestart = st.Settings.Restart
						nt.PendingProblem = st.Settings.Problem
					}
					if st.Stats != nil {
						upBps, downBps, hist := s.tracker.updateNodeNet(nodeID, st.Stats.BytesUp, st.Stats.BytesDown, st.Stats.RTTms, now)
						nt.UpBps = upBps
						nt.DownBps = downBps
						nt.History = hist
					}
					if st.Waiting != nil && (st.Stats == nil || !st.Stats.Secured) {
						nt.State = "waiting"
					} else if st.Stats != nil && !st.Stats.Secured && st.Waiting == nil && !nt.SocksOK {
						nt.State = "waiting"
					} else {
						nt.State = "running"
					}
				}
			}
			nodes[idx] = nt
		}(i, id)
	}
	wg.Wait()

	for _, nt := range nodes {
		if nt.Proc != nil {
			sum.TotalRSSKB += nt.Proc.RSSKB
			sum.TotalCPUPct += nt.Proc.CPUPct
		}
		sum.TotalUpBps += nt.UpBps
		sum.TotalDownBps += nt.DownBps
		switch nt.State {
		case "running":
			sum.Running++
		case "waiting":
			sum.Waiting++
		case "error":
			sum.Error++
		default:
			sum.Stopped++
		}
	}

	return overviewResponse{
		Timestamp: now.UnixMilli(),
		Summary:   sum,
		Panel:     s.readSelfMetrics(),
		System:    readSystemMetrics(),
		Settings:  gs,
		Nodes:     nodes,
	}
}

func (s *server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.collectOverview(false))
}

func (s *server) handleNodeAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidNodeID(id) {
		writeJSONError(w, http.StatusBadRequest, "无效的节点 ID")
		return
	}
	confPath, _, _, _ := s.nodePaths(id)
	if _, err := os.Stat(confPath); err != nil {
		writeJSONError(w, http.StatusNotFound, "节点不存在")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体 JSON 无效")
		return
	}
	if req.Action != "start" && req.Action != "stop" && req.Action != "restart" {
		writeJSONError(w, http.StatusBadRequest, "不支持的操作")
		return
	}
	res := s.sidecar.runNodeAction(id, req.Action)
	if req.Action == "stop" || req.Action == "restart" {
		s.tracker.resetNode(id)
	}
	code := http.StatusOK
	if !res.OK {
		code = http.StatusInternalServerError
	}
	writeJSON(w, code, res)
}

func (s *server) handleAllAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体 JSON 无效")
		return
	}
	if req.Action != "start" && req.Action != "stop" && req.Action != "restart" {
		writeJSONError(w, http.StatusBadRequest, "不支持的操作")
		return
	}
	ids, err := discoverNodes(s.cfg.ConfDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	results := s.sidecar.runAllAction(ids, req.Action)
	allOK := true
	for _, res := range results {
		if req.Action == "stop" || req.Action == "restart" {
			s.tracker.resetNode(res.Node)
		}
		if !res.OK {
			allOK = false
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      allOK,
		"action":  req.Action,
		"results": results,
	})
}

func (s *server) handleGetNodeConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidNodeID(id) {
		writeJSONError(w, http.StatusBadRequest, "无效的节点 ID")
		return
	}
	confPath, sockPath, pidFile, _ := s.nodePaths(id)
	if _, err := os.Stat(confPath); err != nil {
		writeJSONError(w, http.StatusNotFound, "节点不存在")
		return
	}
	rawMap, src, err := s.readRawFieldsMap(confPath, sockPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, running := readPidVerified(pidFile)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"node":            id,
		"file":            filepath.Base(confPath),
		"source":          src,
		"running":         running,
		"hot_reloadable":  running && src == "live",
		"restart_fields":  restartRequiredFields,
		"fields":          sanitizeFieldsForBrowser(rawMap),
	})
}

func (s *server) handleSaveNodeConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidNodeID(id) {
		writeJSONError(w, http.StatusBadRequest, "无效的节点 ID")
		return
	}
	var req struct {
		Fields map[string]json.RawMessage `json:"fields"`
		Apply  string                     `json:"apply"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体 JSON 无效: "+err.Error())
		return
	}
	if len(req.Fields) == 0 {
		writeJSONError(w, http.StatusBadRequest, "没有提交任何设置项")
		return
	}
	resp, code, err := s.saveNodeConfig(id, req.Fields, req.Apply)
	if err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	writeJSON(w, code, resp)
}

func (s *server) handleNodeFlows(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidNodeID(id) {
		writeJSONError(w, http.StatusBadRequest, "无效的节点 ID")
		return
	}
	confPath, sockPath, pidFile, _ := s.nodePaths(id)
	if _, err := os.Stat(confPath); err != nil {
		writeJSONError(w, http.StatusNotFound, "节点不存在")
		return
	}
	if _, alive := readPidVerified(pidFile); !alive {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": id, "via": "stopped", "flows": []yamabikoFlow{}})
		return
	}
	ctrlAddr := parseTOMLStringKey(confPath, "control")
	flows, via, err := fetchYamabikoFlows(sockPath, ctrlAddr)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "读取活跃连接失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": id, "via": via, "flows": flows})
}

func (s *server) handleNodeLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidNodeID(id) {
		writeJSONError(w, http.StatusBadRequest, "无效的节点 ID")
		return
	}
	confPath, sockPath, _, logFile := s.nodePaths(id)
	if _, err := os.Stat(confPath); err != nil {
		writeJSONError(w, http.StatusNotFound, "节点不存在")
		return
	}
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	lines, via, err := fetchYamabikoLogs(sockPath, logFile, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读取日志失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": id, "via": via, "lines": lines})
}

func (s *server) handlePanelLogs(w http.ResponseWriter, r *http.Request) {
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}
	logFile := filepath.Join(s.cfg.RunDir, "tsubasa-webui.log")
	lines, err := tailLogFile(logFile, limit)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": "__panel__", "via": "none", "lines": []yamabikoLogLine{}})
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "读取面板日志失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": "__panel__", "via": "file", "lines": lines})
}

func (s *server) handleGetGlobalSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.readGlobalSettings()})
}

func (s *server) handleSaveGlobalSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GoMemLimit       *string `json:"go_mem_limit"`
		AutostartSidecar *bool   `json:"autostart_sidecar"`
		AutostartWebUI   *bool   `json:"autostart_webui"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体 JSON 无效")
		return
	}
	gs, err := s.saveGlobalSettings(req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": gs})
}
