package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

func shellExecutable() string {
	const androidSh = "/system/bin/sh"
	if fi, err := os.Stat(androidSh); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		return androidSh
	}
	return "sh"
}

type sidecarController struct {
	scriptPath string
	mu         sync.Mutex
	nodeLocks  map[string]*sync.Mutex
}

type actionResult struct {
	OK         bool   `json:"ok"`
	Action     string `json:"action"`
	Node       string `json:"node"`
	Output     string `json:"output"`
	DurationMS int64  `json:"duration_ms"`
}

func newSidecarController(scriptPath string) *sidecarController {
	return &sidecarController{
		scriptPath: scriptPath,
		nodeLocks:  make(map[string]*sync.Mutex),
	}
}

func (c *sidecarController) lockFor(key string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.nodeLocks[key]
	if !ok {
		m = &sync.Mutex{}
		c.nodeLocks[key] = m
	}
	return m
}

func (c *sidecarController) runNodeAction(nodeID, action string) actionResult {
	lock := c.lockFor(nodeID)
	lock.Lock()
	defer lock.Unlock()

	start := time.Now()
	if !isValidNodeID(nodeID) {
		return actionResult{OK: false, Action: action, Node: nodeID, Output: "invalid node id"}
	}
	if action != "start" && action != "stop" && action != "restart" {
		return actionResult{OK: false, Action: action, Node: nodeID, Output: "invalid action"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, shellExecutable(), c.scriptPath, action, nodeID)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	res := actionResult{
		OK:         err == nil,
		Action:     action,
		Node:       nodeID,
		Output:     strings.TrimSpace(string(out)),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if err != nil && res.Output == "" {
		res.Output = fmt.Sprintf("%s failed: %v", action, err)
	}
	return res
}

func (c *sidecarController) runAllAction(nodeIDs []string, action string) []actionResult {
	results := make([]actionResult, len(nodeIDs))
	var wg sync.WaitGroup
	for i, id := range nodeIDs {
		wg.Add(1)
		go func(idx int, nodeID string) {
			defer wg.Done()
			results[idx] = c.runNodeAction(nodeID, action)
		}(i, id)
	}
	wg.Wait()
	return results
}
