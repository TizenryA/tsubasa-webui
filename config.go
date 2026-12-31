package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	memLimitRe = regexp.MustCompile(`^[0-9]{2,4}(MiB|GiB)$`)

	editableFieldKeys = map[string]bool{
		"exits":          true,
		"active":         true,
		"tun_addr":       true,
		"tun":            true,
		"tun_mtu":        true,
		"mtu":            true,
		"max_rate":       true,
		"conn_window":    true,
		"transport":      true,
		"mode":           true,
		"socks_listen":   true,
		"window":         true,
		"policy":         true,
		"calibrate":      true,
		"pmtu":           true,
		"keepalive":      true,
		"hop":            true,
		"report":         true,
		"autotune":       true,
		"verbose":        true,
		"fec_enabled":    true,
		"fec_gen":        true,
		"fec_min":        true,
		"fec_target":     true,
		"fec_harq":       true,
		"cc_enabled":     true,
		"obfs_enabled":   true,
		"obfs_prefix":    true,
		"look":           true,
		"look_name":      true,
		"server_ports":   true,
		"control":        true,
		"metrics":        true,
		"reorder":        true,
		"reorder_hold":   true,
		"reorder_depth":  true,
		"paths":          true,
		"renew_flows":    true,
		"apps_smart_dns": true,
		"streams_tcp":    true,
		"streams_udp":    true,
		"streams_http3":  true,
		"password":       true,
	}

	restartRequiredFields = []string{
		"mode", "socks_listen", "tun", "tun_addr", "tun_mtu",
		"route_ipv6", "conn_window", "control", "names_enabled", "names_remember",
	}
)

// yamabikoFields mirrors AFK-in-RL/yamabiko internal/yamabiko/fields.go cfgFields.
type yamabikoFields struct {
	Exits          []string            `json:"exits"`
	Nodes          []string            `json:"nodes"`
	HasPassword    bool                `json:"has_password,omitempty"`
	Password       string              `json:"password,omitempty"`
	Active         string              `json:"active"`
	TunAddr        string              `json:"tun_addr"`
	Tun            string              `json:"tun"`
	TunMTU         int                 `json:"tun_mtu"`
	LetIn          *bool               `json:"let_in,omitempty"`
	MTU            int                 `json:"mtu"`
	MaxRate        string              `json:"max_rate"`
	ConnWindow     string              `json:"conn_window"`
	Transport      string              `json:"transport"`
	Mode           string              `json:"mode"`
	SocksListen    string              `json:"socks_listen"`
	Window         string              `json:"window"`
	Policy         string              `json:"policy"`
	Calibrate      bool                `json:"calibrate"`
	PMTU           bool                `json:"pmtu"`
	Keepalive      string              `json:"keepalive"`
	Hop            string              `json:"hop"`
	Report         string              `json:"report"`
	Autotune       string              `json:"autotune"`
	Verbose        bool                `json:"verbose"`
	FECEnabled     bool                `json:"fec_enabled"`
	FECGen         int                 `json:"fec_gen"`
	FECMin         int                 `json:"fec_min"`
	FECTarget      float64             `json:"fec_target"`
	FECHARQ        bool                `json:"fec_harq"`
	CCEnabled      bool                `json:"cc_enabled"`
	ObfsEnabled    bool                `json:"obfs_enabled"`
	ObfsPrefix     string              `json:"obfs_prefix"`
	Look           string              `json:"look"`
	LookName       string              `json:"look_name"`
	ServerPorts    []uint16            `json:"server_ports,omitempty"`
	LookCut        []string            `json:"look_cut,omitempty"`
	Domestic       string              `json:"domestic"`
	Direct         []string            `json:"direct"`
	RouteRules     []string            `json:"route_rules"`
	RouteIPv6      string              `json:"route_ipv6"`
	DNS            []string            `json:"dns"`
	RouteSplit     string              `json:"route_split,omitempty"`
	RouteRefresh   string              `json:"route_refresh,omitempty"`
	RouteGeosite   string              `json:"route_geosite,omitempty"`
	Control        string              `json:"control"`
	Metrics        string              `json:"metrics"`
	Reorder        bool                `json:"reorder"`
	ReorderHold    string              `json:"reorder_hold"`
	ReorderDepth   int                 `json:"reorder_depth"`
	Paths          int                 `json:"paths"`
	RenewFlows     *bool               `json:"renew_flows,omitempty"`
	AppsSmartDNS   string              `json:"apps_smart_dns,omitempty"`
	NamesEnabled   *bool               `json:"names_enabled,omitempty"`
	NamesAuto      *bool               `json:"names_auto,omitempty"`
	NamesRemember  *bool               `json:"names_remember,omitempty"`
	NamesAtOnce    *bool               `json:"names_at_once,omitempty"`
	NamesDomestic  []string            `json:"names_domestic,omitempty"`
	NamesProbe     []string            `json:"names_probe,omitempty"`
	NamesSubnet    string              `json:"names_subnet,omitempty"`
	NamesStale     string              `json:"names_serve_stale,omitempty"`
	StreamsTCP     *bool               `json:"streams_tcp,omitempty"`
	StreamsUDP     *bool               `json:"streams_udp,omitempty"`
	StreamsH3      *bool               `json:"streams_http3,omitempty"`
	SocksAllow     []string            `json:"socks_allow,omitempty"`
	SocksNoKey     []string            `json:"socks_no_key,omitempty"`
	SocksKeys      map[string]string   `json:"socks_keys,omitempty"`
	Lanes          map[string][]string `json:"lanes,omitempty"`
	GatewayEnabled *bool               `json:"gateway_enabled,omitempty"`
	GatewayLAN     []string            `json:"gateway_lan,omitempty"`
	MeshDir        string              `json:"mesh_dir,omitempty"`
	MeshFind       *bool               `json:"mesh_find,omitempty"`
	SubURL         string              `json:"sub_url"`
	SubUpdated     string              `json:"sub_updated"`
	SubNodes       []string            `json:"sub_nodes"`
}

func (s *server) nodePaths(id string) (confPath, sockPath, pidFile, logFile string) {
	base := "yamabiko-" + id
	confPath = filepath.Join(s.cfg.ConfDir, base+".toml")
	sockPath = filepath.Join(s.cfg.ConfDir, base+".sock")
	pidFile = filepath.Join(s.cfg.RunDir, base+".pid")
	logFile = filepath.Join(s.cfg.RunDir, base+".log")
	return
}

func (s *server) readRawFieldsMap(confPath, sockPath string) (map[string]json.RawMessage, string, error) {
	var raw []byte
	source := "offline"
	if fi, err := os.Stat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if b, _, gerr := doControlGET(sockPath, "", "/config/fields", 2*time.Second); gerr == nil {
			raw = b
			source = "live"
		}
	}
	if raw == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, s.cfg.YamabikoBin, "-fields", "-config", confPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return nil, source, fmt.Errorf("yamabiko -fields failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		raw = out
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, source, fmt.Errorf("parse fields JSON: %w", err)
	}
	return m, source, nil
}

func sanitizeFieldsForBrowser(m map[string]json.RawMessage) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k == "password" {
			continue
		}
		if k == "defaults" {
			var def map[string]any
			if err := json.Unmarshal(v, &def); err == nil {
				delete(def, "countries")
				out[k] = def
			}
			continue
		}
		var val any
		if err := json.Unmarshal(v, &val); err == nil {
			out[k] = val
		}
	}
	return out
}

func validateInterlocks(m map[string]json.RawMessage) error {
	getStr := func(key, def string) string {
		raw, ok := m[key]
		if !ok {
			return def
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return def
		}
		return strings.ToLower(strings.TrimSpace(s))
	}
	getBool := func(key string) bool {
		raw, ok := m[key]
		if !ok {
			return false
		}
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return false
		}
		return b
	}
	getInt := func(key string, def int) int {
		raw, ok := m[key]
		if !ok {
			return def
		}
		var n int
		if err := json.Unmarshal(raw, &n); err != nil {
			return def
		}
		return n
	}

	tp := getStr("transport", "udp")
	if tp != "udp" && tp != "faketcp" && tp != "faketcp-auto" {
		return fmt.Errorf("不支持的传输模式 %q（仅允许 udp / faketcp / faketcp-auto）", tp)
	}
	look := getStr("look", "none")
	if look == "" {
		look = "none"
	}
	if look != "none" && look != "quic" && look != "tls" {
		return fmt.Errorf("不支持的伪装模式 %q（仅允许 none / quic / tls）", look)
	}
	if tp == "faketcp" && look == "quic" {
		return fmt.Errorf("传输模式 faketcp 仅支持 TLS 伪装（look=tls）或关闭伪装（look=none），不能使用 quic")
	}
	if (tp == "udp" || tp == "faketcp-auto") && look == "tls" {
		return fmt.Errorf("传输模式 %s 仅支持 QUIC 伪装（look=quic）或关闭伪装（look=none），不能使用 tls", tp)
	}
	if look != "none" && getBool("obfs_enabled") {
		return fmt.Errorf("启用伪装（look=%s）时必须关闭 [obfs] 字节混淆（二者互斥）", look)
	}
	paths := getInt("paths", 1)
	if paths < 1 || paths > 16 {
		return fmt.Errorf("多路路径数 paths 必须在 1 到 16 之间（当前 %d）", paths)
	}
	return nil
}

func (s *server) saveNodeConfig(id string, updates map[string]json.RawMessage, apply string) (map[string]any, int, error) {
	confPath, sockPath, pidFile, _ := s.nodePaths(id)
	if _, err := os.Stat(confPath); err != nil {
		return nil, http.StatusNotFound, fmt.Errorf("找不到节点配置: %s", id)
	}
	if apply == "" {
		apply = "hot"
	}
	if apply != "hot" && apply != "restart" && apply != "save" {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid apply mode %q", apply)
	}

	// Read current full field map from live socket if available, else yamabiko -fields.
	fullMap, src, err := s.readRawFieldsMap(confPath, sockPath)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}

	// Strip read-only / non-editable metadata before sending or composing.
	delete(fullMap, "defaults")
	delete(fullMap, "has_password")
	delete(fullMap, "look_cut")
	delete(fullMap, "node_specs")

	var newPassword string
	for k, v := range updates {
		if !editableFieldKeys[k] {
			return nil, http.StatusBadRequest, fmt.Errorf("不允许修改字段 %q", k)
		}
		if k == "password" {
			var pw string
			if err := json.Unmarshal(v, &pw); err != nil {
				return nil, http.StatusBadRequest, fmt.Errorf("password 必须是字符串")
			}
			newPassword = pw
			continue
		}
		// Null clears optional pointer fields cleanly.
		fullMap[k] = v
	}
	if newPassword != "" {
		pwJSON, _ := json.Marshal(newPassword)
		fullMap["password"] = pwJSON
	} else {
		delete(fullMap, "password")
	}

	if err := validateInterlocks(fullMap); err != nil {
		return nil, http.StatusBadRequest, err
	}

	_, running := readPidVerified(pidFile)
	sockReady := false
	if fi, err := os.Stat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
		sockReady = true
	}

	backupPath := confPath + ".bak.webui"
	note := ""
	method := "offline"
	needsRestart := false

	if apply == "hot" && running && sockReady && src == "live" {
		// Online hot-apply through yamabiko's own Unix control socket.
		if err := copyFileSecure(confPath, backupPath); err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("备份原配置失败: %w", err)
		}
		payload, err := json.Marshal(fullMap)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		cli := unixHTTPClient(sockPath, 10*time.Second)
		req, err := http.NewRequest(http.MethodPost, "http://unix/config/fields", bytes.NewReader(payload))
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := cli.Do(req)
		if err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("连接控制套接字失败: %w", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return nil, http.StatusBadRequest, fmt.Errorf("%s", strings.TrimSpace(string(body)))
		}
		note = strings.TrimSpace(string(body))
		method = "hot"
		if strings.Contains(note, "starts again") || strings.Contains(note, "restart yamabiko") {
			needsRestart = true
		}
		// Re-check /status settings.restart for precision.
		if st, _, serr := fetchYamabikoStatus(sockPath, ""); serr == nil && st.Settings != nil && len(st.Settings.Restart) > 0 {
			needsRestart = true
		}
	} else {
		// Offline / disk-first path: decode full struct, render TOML, validate with yamabiko -check, atomic replace.
		mergedBytes, err := json.Marshal(fullMap)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		var f yamabikoFields
		if err := json.Unmarshal(mergedBytes, &f); err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("字段类型错误: %v", err)
		}
		password := newPassword
		if password == "" {
			password = parseTOMLStringKey(confPath, "password")
		}
		tomlStr := composeYamabikoTOML(f, password)

		tmpPath := fmt.Sprintf("%s.tmp.%d", confPath, os.Getpid())
		defer os.Remove(tmpPath)
		if err := os.WriteFile(tmpPath, []byte(tomlStr), 0o600); err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("写入临时配置失败: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, s.cfg.YamabikoBin, "-check", "-config", tmpPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return nil, http.StatusBadRequest, fmt.Errorf("配置校验未通过: %s", msg)
		}
		if err := copyFileSecure(confPath, backupPath); err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("备份原配置失败: %w", err)
		}
		preserveOwnership(confPath, tmpPath)
		_ = os.Chmod(tmpPath, 0o600)
		if err := os.Rename(tmpPath, confPath); err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("替换配置失败: %w", err)
		}
		note = fmt.Sprintf("已通过校验并写入 %s（备份: %s）", filepath.Base(confPath), filepath.Base(backupPath))
		method = "disk"
		if running && apply == "save" {
			needsRestart = true
		}
	}

	var restartRes *actionResult
	if apply == "restart" {
		res := s.sidecar.runNodeAction(id, "restart")
		restartRes = &res
		s.tracker.resetNode(id)
		needsRestart = false
		if res.OK {
			note += "；已重启节点使其生效"
		} else {
			note += "；配置已保存，但重启失败: " + res.Output
		}
	}

	resp := map[string]any{
		"ok":            true,
		"node":          id,
		"method":        method,
		"note":          note,
		"needs_restart": needsRestart,
		"backup":        filepath.Base(backupPath),
	}
	if restartRes != nil {
		resp["restart"] = restartRes
	}
	return resp, http.StatusOK, nil
}

func copyFileSecure(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		return err
	}
	preserveOwnership(src, dst)
	return nil
}

func preserveOwnership(src, dst string) {
	fi, err := os.Stat(src)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(dst, int(st.Uid), int(st.Gid))
	}
}

// composeYamabikoTOML mirrors AFK-in-RL/yamabiko internal/yamabiko/fields.go composeTOML.
func composeYamabikoTOML(f yamabikoFields, password string) string {
	var b strings.Builder
	q := strconv.Quote
	arr := func(items []string) string {
		parts := make([]string, 0, len(items))
		for _, s := range items {
			if s = strings.TrimSpace(s); s != "" {
				parts = append(parts, q(s))
			}
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	b.WriteString("# yamabiko.toml — written by tsubasa-webui\n")
	if password != "" {
		fmt.Fprintf(&b, "password = %s\n", q(password))
	}
	if len(f.Exits) > 0 {
		fmt.Fprintf(&b, "exits  = %s\n", arr(f.Exits))
	}
	if len(f.Nodes) > 0 || len(f.Exits) == 0 {
		fmt.Fprintf(&b, "nodes  = %s\n", arr(f.Nodes))
	}
	if f.Active != "" {
		fmt.Fprintf(&b, "active = %s\n", q(f.Active))
	}
	fmt.Fprintf(&b, "tun-addr = %s\n", q(f.TunAddr))
	if f.LetIn != nil {
		fmt.Fprintf(&b, "let-in = %v\n", *f.LetIn)
	}
	fmt.Fprintf(&b, "tun      = %s\n", q(f.Tun))
	fmt.Fprintf(&b, "tun-mtu  = %d\n", f.TunMTU)
	fmt.Fprintf(&b, "mtu      = %d\n", f.MTU)
	if r := strings.TrimSpace(f.MaxRate); r != "" {
		fmt.Fprintf(&b, "max-rate = %s\n", q(r))
	}
	if w := strings.TrimSpace(f.ConnWindow); w != "" {
		fmt.Fprintf(&b, "conn-window = %s\n", q(w))
	}
	tp := strings.TrimSpace(f.Transport)
	if tp == "" {
		tp = "udp"
	}
	fmt.Fprintf(&b, "transport = %s\n", q(tp))
	if look := strings.ToLower(strings.TrimSpace(f.Look)); look != "" && look != "none" {
		fmt.Fprintf(&b, "look = %s\n", q(look))
	}
	if name := strings.TrimSpace(f.LookName); name != "" {
		fmt.Fprintf(&b, "look-name = %s\n", q(name))
	}
	if len(f.ServerPorts) > 0 {
		parts := make([]string, len(f.ServerPorts))
		for i, p := range f.ServerPorts {
			parts[i] = strconv.Itoa(int(p))
		}
		fmt.Fprintf(&b, "server-ports = [%s]\n", strings.Join(parts, ", "))
	}
	if f.Mode != "" {
		fmt.Fprintf(&b, "mode = %s\n", q(f.Mode))
	}
	if f.SocksListen != "" {
		fmt.Fprintf(&b, "socks-listen = %s\n", q(f.SocksListen))
	}
	if f.DNS != nil {
		fmt.Fprintf(&b, "dns = %s\n", arr(f.DNS))
	}
	fmt.Fprintf(&b, "window   = %s\n", q(f.Window))
	fmt.Fprintf(&b, "policy   = %s\n", q(f.Policy))
	fmt.Fprintf(&b, "calibrate = %v\n", f.Calibrate)
	fmt.Fprintf(&b, "pmtu      = %v\n", f.PMTU)
	fmt.Fprintf(&b, "reorder   = %v\n", f.Reorder)
	if h := strings.TrimSpace(f.ReorderHold); h != "" {
		fmt.Fprintf(&b, "reorder-hold = %s\n", q(h))
	}
	if f.ReorderDepth > 0 {
		fmt.Fprintf(&b, "reorder-depth = %d\n", f.ReorderDepth)
	}
	if f.Paths > 1 {
		fmt.Fprintf(&b, "paths     = %d\n", f.Paths)
	}
	if f.RenewFlows != nil {
		fmt.Fprintf(&b, "renew-flows = %v\n", *f.RenewFlows)
	}
	if f.Keepalive != "" {
		fmt.Fprintf(&b, "keepalive = %s\n", q(f.Keepalive))
	}
	if f.Hop != "" {
		fmt.Fprintf(&b, "hop       = %s\n", q(f.Hop))
	}
	if f.Report != "" {
		fmt.Fprintf(&b, "report   = %s\n", q(f.Report))
	}
	if f.Autotune != "" {
		fmt.Fprintf(&b, "autotune = %s\n", q(f.Autotune))
	}
	if f.Verbose {
		fmt.Fprintf(&b, "verbose  = true\n")
	}
	if f.Control != "" {
		fmt.Fprintf(&b, "control  = %s\n", q(f.Control))
	}
	if f.Metrics != "" {
		fmt.Fprintf(&b, "metrics  = %s\n", q(f.Metrics))
	}
	fmt.Fprintf(&b, "\n[fec]\nenabled = %v\ngen = %d\nmin = %d\n", f.FECEnabled, f.FECGen, f.FECMin)
	if f.FECTarget != 0 {
		fmt.Fprintf(&b, "target = %v\n", f.FECTarget)
	}
	fmt.Fprintf(&b, "harq = %v\n", f.FECHARQ)
	fmt.Fprintf(&b, "\n[cc]\nenabled = %v\n", f.CCEnabled)
	fmt.Fprintf(&b, "\n[obfs]\nenabled = %v\n", f.ObfsEnabled)
	if f.ObfsPrefix != "" {
		fmt.Fprintf(&b, "prefix = %s\n", q(f.ObfsPrefix))
	}
	fmt.Fprintf(&b, "\n[route]\n")
	if home := strings.ToLower(strings.TrimSpace(f.Domestic)); home != "" {
		fmt.Fprintf(&b, "domestic = %s\n", q(home))
	}
	if len(f.Direct) > 0 {
		fmt.Fprintf(&b, "direct = %s\n", arr(f.Direct))
	}
	if len(f.RouteRules) > 0 {
		fmt.Fprintf(&b, "rules = %s\n", arr(f.RouteRules))
	}
	if v := strings.TrimSpace(f.RouteIPv6); v != "" {
		fmt.Fprintf(&b, "ipv6 = %s\n", q(v))
	}
	if v := strings.TrimSpace(f.RouteRefresh); v != "" {
		fmt.Fprintf(&b, "refresh = %s\n", q(v))
	}
	if v := strings.TrimSpace(f.RouteGeosite); v != "" {
		fmt.Fprintf(&b, "geosite = %s\n", q(v))
	}
	if v := strings.TrimSpace(f.RouteSplit); v != "" {
		fmt.Fprintf(&b, "split = %s\n", q(v))
	}
	if v := strings.TrimSpace(f.AppsSmartDNS); v != "" {
		fmt.Fprintf(&b, "\n[apps]\nsmart-dns = %s\n", q(v))
	}
	if f.NamesEnabled != nil || f.NamesAuto != nil || f.NamesRemember != nil || f.NamesAtOnce != nil || f.NamesDomestic != nil || f.NamesProbe != nil || strings.TrimSpace(f.NamesSubnet) != "" || strings.TrimSpace(f.NamesStale) != "" {
		b.WriteString("\n[names]\n")
		if f.NamesEnabled != nil {
			fmt.Fprintf(&b, "enabled = %v\n", *f.NamesEnabled)
		}
		if f.NamesAuto != nil {
			fmt.Fprintf(&b, "auto = %v\n", *f.NamesAuto)
		}
		if f.NamesRemember != nil {
			fmt.Fprintf(&b, "remember = %v\n", *f.NamesRemember)
		}
		if f.NamesAtOnce != nil {
			fmt.Fprintf(&b, "at-once = %v\n", *f.NamesAtOnce)
		}
		if f.NamesDomestic != nil {
			fmt.Fprintf(&b, "domestic = %s\n", arr(f.NamesDomestic))
		}
		if f.NamesProbe != nil {
			fmt.Fprintf(&b, "probe = %s\n", arr(f.NamesProbe))
		}
		if v := strings.TrimSpace(f.NamesSubnet); v != "" {
			fmt.Fprintf(&b, "subnet = %s\n", q(v))
		}
		if v := strings.TrimSpace(f.NamesStale); v != "" {
			fmt.Fprintf(&b, "serve-stale = %s\n", q(v))
		}
	}
	if f.StreamsTCP != nil || f.StreamsUDP != nil || f.StreamsH3 != nil {
		b.WriteString("\n[streams]\n")
		if f.StreamsTCP != nil {
			fmt.Fprintf(&b, "tcp = %v\n", *f.StreamsTCP)
		}
		if f.StreamsUDP != nil {
			fmt.Fprintf(&b, "udp = %v\n", *f.StreamsUDP)
		}
		if f.StreamsH3 != nil {
			fmt.Fprintf(&b, "http3 = %v\n", *f.StreamsH3)
		}
	}
	if f.SocksAllow != nil || f.SocksNoKey != nil {
		b.WriteString("\n[socks]\n")
		if f.SocksAllow != nil {
			fmt.Fprintf(&b, "allow = %s\n", arr(f.SocksAllow))
		}
		if f.SocksNoKey != nil {
			fmt.Fprintf(&b, "no-key = %s\n", arr(f.SocksNoKey))
		}
	}
	if f.GatewayEnabled != nil || f.GatewayLAN != nil {
		b.WriteString("\n[gateway]\n")
		if f.GatewayEnabled != nil {
			fmt.Fprintf(&b, "enabled = %v\n", *f.GatewayEnabled)
		}
		if f.GatewayLAN != nil {
			fmt.Fprintf(&b, "lan = %s\n", arr(f.GatewayLAN))
		}
	}
	if f.MeshDir != "" || f.MeshFind != nil {
		b.WriteString("\n[mesh]\n")
	}
	if f.MeshFind != nil {
		fmt.Fprintf(&b, "find = %v\n", *f.MeshFind)
	}
	if f.MeshDir != "" {
		fmt.Fprintf(&b, "dir = %s\n", q(f.MeshDir))
	}
	if len(f.Lanes) > 0 {
		b.WriteString("\n[lanes]\n")
		names := make([]string, 0, len(f.Lanes))
		for n := range f.Lanes {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if on := f.Lanes[n]; len(on) == 1 {
				fmt.Fprintf(&b, "%s = %s\n", q(n), q(strings.TrimSpace(on[0])))
			} else {
				fmt.Fprintf(&b, "%s = %s\n", q(n), arr(on))
			}
		}
	}
	if len(f.SocksKeys) > 0 {
		names := make([]string, 0, len(f.SocksKeys))
		for n := range f.SocksKeys {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString("\n[socks-keys]\n")
		for _, n := range names {
			fmt.Fprintf(&b, "%s = %s\n", n, q(f.SocksKeys[n]))
		}
	}
	if strings.TrimSpace(f.SubURL) != "" {
		fmt.Fprintf(&b, "\n[subscription]\nurl = %s\n", q(strings.TrimSpace(f.SubURL)))
		if f.SubUpdated != "" {
			fmt.Fprintf(&b, "updated = %s\n", q(f.SubUpdated))
		}
		fmt.Fprintf(&b, "nodes = %s\n", arr(f.SubNodes))
	}
	return b.String()
}

type globalSettings struct {
	GoMemLimit       string `json:"go_mem_limit"`
	AutostartSidecar bool   `json:"autostart_sidecar"`
	AutostartWebUI   bool   `json:"autostart_webui"`
	WebUIListen      string `json:"webui_listen"`
	WebUIMemLimit    string `json:"webui_mem_limit"`
	BootScriptReady  bool   `json:"boot_script_ready"`
	BootScriptPath   string `json:"boot_script_path"`
}

func parseEnvFile(path string) map[string]string {
	out := make(map[string]string)
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

func (s *server) readGlobalSettings() globalSettings {
	sidecarEnv := parseEnvFile(filepath.Join(s.cfg.ConfDir, "sidecar.env"))
	webuiEnv := parseEnvFile(filepath.Join(s.cfg.ConfDir, "webui.env"))

	mem := sidecarEnv["GOMEMLIMIT"]
	if !memLimitRe.MatchString(mem) {
		mem = "96MiB"
	}
	webuiMem := webuiEnv["WEBUI_MEM_LIMIT"]
	if !memLimitRe.MatchString(webuiMem) {
		webuiMem = "32MiB"
	}
	webuiListen := webuiEnv["WEBUI_LISTEN"]
	if webuiListen == "" {
		webuiListen = s.cfg.Listen
	}
	autoSidecar := webuiEnv["AUTOSTART_SIDECAR"] != "0"
	autoWebUI := webuiEnv["AUTOSTART_WEBUI"] != "0"

	bootReady := false
	if fi, err := os.Stat(s.cfg.BootScript); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		bootReady = true
	}

	return globalSettings{
		GoMemLimit:       mem,
		AutostartSidecar: autoSidecar,
		AutostartWebUI:   autoWebUI,
		WebUIListen:      webuiListen,
		WebUIMemLimit:    webuiMem,
		BootScriptReady:  bootReady,
		BootScriptPath:   s.cfg.BootScript,
	}
}

func (s *server) saveGlobalSettings(in struct {
	GoMemLimit       *string `json:"go_mem_limit"`
	AutostartSidecar *bool   `json:"autostart_sidecar"`
	AutostartWebUI   *bool   `json:"autostart_webui"`
}) (globalSettings, error) {
	cur := s.readGlobalSettings()
	if in.GoMemLimit != nil {
		mem := strings.TrimSpace(*in.GoMemLimit)
		if !memLimitRe.MatchString(mem) {
			return cur, fmt.Errorf("GOMEMLIMIT 格式无效（例如 64MiB、96MiB、128MiB、1GiB）")
		}
		cur.GoMemLimit = mem
	}
	if in.AutostartSidecar != nil {
		cur.AutostartSidecar = *in.AutostartSidecar
	}
	if in.AutostartWebUI != nil {
		cur.AutostartWebUI = *in.AutostartWebUI
	}

	if err := os.MkdirAll(s.cfg.ConfDir, 0o700); err != nil {
		return cur, err
	}

	sidecarContent := fmt.Sprintf("# Managed by tsubasa-webui\nGOMEMLIMIT=%q\n", cur.GoMemLimit)
	sidecarPath := filepath.Join(s.cfg.ConfDir, "sidecar.env")
	if err := writeAtomic(sidecarPath, []byte(sidecarContent), 0o600); err != nil {
		return cur, err
	}

	autoS, autoW := "0", "0"
	if cur.AutostartSidecar {
		autoS = "1"
	}
	if cur.AutostartWebUI {
		autoW = "1"
	}
	webuiContent := fmt.Sprintf(
		"# Managed by tsubasa-webui\nWEBUI_LISTEN=%q\nWEBUI_MEM_LIMIT=%q\nAUTOSTART_SIDECAR=%s\nAUTOSTART_WEBUI=%s\n",
		cur.WebUIListen, cur.WebUIMemLimit, autoS, autoW,
	)
	webuiPath := filepath.Join(s.cfg.ConfDir, "webui.env")
	if err := writeAtomic(webuiPath, []byte(webuiContent), 0o600); err != nil {
		return cur, err
	}

	return s.readGlobalSettings(), nil
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func parseMemLimitBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "GiB") {
		n, err := strconv.ParseInt(strings.TrimSuffix(s, "GiB"), 10, 64)
		if err == nil {
			return n * 1024 * 1024 * 1024
		}
	}
	if strings.HasSuffix(s, "MiB") {
		n, err := strconv.ParseInt(strings.TrimSuffix(s, "MiB"), 10, 64)
		if err == nil {
			return n * 1024 * 1024
		}
	}
	return 96 * 1024 * 1024
}
