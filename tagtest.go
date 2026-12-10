package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
)

type nodeTagTestProgress struct {
	Running    bool   `json:"running"`
	Total      int    `json:"total"`
	Processed  int    `json:"processed"`
	Completed  int    `json:"completed"`
	Offline    int    `json:"offline"`
	Incomplete int    `json:"incomplete"`
	Skipped    int    `json:"skipped"`
	Error      string `json:"error,omitempty"`
}

type nodeTagTester struct {
	mu       sync.Mutex
	progress nodeTagTestProgress
	ctx      context.Context
	probe    func(node.Profile, context.Context) (time.Duration, netip.Addr, error)
	lookup   func(context.Context, netip.Addr) (nodeGeo, error)
}

func (a *app) nodeTagTestStatus(w http.ResponseWriter, _ *http.Request) {
	a.tagTester.mu.Lock()
	progress := a.tagTester.progress
	a.tagTester.mu.Unlock()
	writeJSON(w, http.StatusOK, progress)
}

func (a *app) startNodeTagTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeIDs []int64 `json:"nodeIds"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.NodeIDs) > maxLines {
		writeError(w, http.StatusBadRequest, "手动选中测试时，每次最多选择 2000 个节点")
		return
	}
	for _, id := range body.NodeIDs {
		if id <= 0 {
			writeError(w, http.StatusBadRequest, "所选节点编号无效")
			return
		}
	}
	ids, err := a.store.nodeTagTargets(r.Context(), body.NodeIDs)
	if err != nil {
		serverError(w, err)
		return
	}
	tester := &a.tagTester
	tester.mu.Lock()
	if tester.progress.Running {
		progress := tester.progress
		tester.mu.Unlock()
		writeJSON(w, http.StatusOK, progress)
		return
	}
	progress := nodeTagTestProgress{Running: len(ids) > 0, Total: len(ids)}
	tester.progress = progress
	tester.mu.Unlock()
	if progress.Running {
		go a.runNodeTagTest(ids)
	}
	writeJSON(w, http.StatusOK, progress)
}

func (s *store) nodeTagTargets(ctx context.Context, selected []int64) ([]int64, error) {
	query := "SELECT id FROM nodes WHERE EXISTS(SELECT 1 FROM json_each(nodes.tags) WHERE value=?) ORDER BY id"
	args := []any{pendingTestTag}
	if len(selected) > 0 {
		encoded, _ := json.Marshal(selected)
		query = "SELECT id FROM nodes WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id"
		args = []any{string(encoded)}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type geoLookupResult struct {
	data nodeGeo
	ok   bool
}

type nodeTagTestOutcome struct {
	status  string
	offline bool
}

func (a *app) runNodeTagTest(ids []int64) {
	tester := &a.tagTester
	ctx := tester.ctx
	results := make(map[netip.Addr]geoLookupResult)
	rateLimited := false
	var jobErr error
	for _, id := range ids {
		outcome, err := a.testNodeTags(ctx, id, results, &rateLimited)
		if err != nil {
			jobErr = err
			break
		}
		tester.mu.Lock()
		tester.progress.Processed++
		if outcome.offline {
			tester.progress.Offline++
		}
		switch outcome.status {
		case "complete":
			tester.progress.Completed++
		case "incomplete":
			tester.progress.Incomplete++
		default:
			tester.progress.Skipped++
		}
		tester.mu.Unlock()
	}
	tester.mu.Lock()
	if jobErr != nil && ctx.Err() == nil {
		tester.progress.Error = "测试中断，请刷新节点状态后重试。"
		log.Printf("RXControl 节点标签测试失败: %v", jobErr)
	}
	tester.progress.Running = false
	tester.mu.Unlock()
}

func (a *app) testNodeTags(ctx context.Context, id int64, results map[netip.Addr]geoLookupResult, rateLimited *bool) (nodeTagTestOutcome, error) {
	var uri string
	err := a.store.db.QueryRowContext(ctx, "SELECT uri FROM nodes WHERE id=?", id).Scan(&uri)
	if errors.Is(err, sql.ErrNoRows) {
		return nodeTagTestOutcome{}, nil
	}
	if err != nil {
		return nodeTagTestOutcome{}, err
	}
	profile, err := node.Parse(uri)
	if err != nil {
		return nodeTagTestOutcome{}, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	latency, address, probeErr := a.tagTester.probe(profile, probeCtx)
	cancel()
	if ctx.Err() != nil {
		return nodeTagTestOutcome{}, ctx.Err()
	}
	status := "online"
	switch {
	case errors.Is(probeErr, node.ErrProbeUnsupported):
		status = "unsupported"
	case probeErr != nil:
		status = "offline"
	}
	if err := a.store.saveNodeHealth(ctx, id, uri, status, latency, a.now(), false); err != nil {
		return nodeTagTestOutcome{}, err
	}
	var result geoLookupResult
	complete := !address.IsValid() && status == "unsupported"
	if address.IsValid() {
		var found bool
		result, found = results[address]
		if !found && !*rateLimited {
			lookupCtx, stop := context.WithTimeout(ctx, 9*time.Second)
			geo, lookupErr := a.tagTester.lookup(lookupCtx, address)
			stop()
			result = geoLookupResult{data: geo, ok: lookupErr == nil}
			results[address] = result
			*rateLimited = errors.Is(lookupErr, errNodeGeoRateLimited)
		}
		complete = result.ok
	}
	changed, err := a.store.applyTestTags(ctx, id, uri, networkTags(profile, result.data), result.data, complete)
	if err != nil || !changed {
		return nodeTagTestOutcome{}, err
	}
	outcome := nodeTagTestOutcome{offline: status == "offline"}
	switch {
	case !complete:
		outcome.status = "incomplete"
	case status == "unsupported" && !address.IsValid():
		outcome.status = "skipped"
	default:
		outcome.status = "complete"
	}
	return outcome, nil
}

func normalizeCountryCode(value string) string {
	code := strings.ToUpper(strings.TrimSpace(value))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	return code
}

func normalizeISPType(value string) string {
	switch kind := strings.ToLower(strings.TrimSpace(value)); kind {
	case "hosting", "idc", "datacenter", "data center":
		return "hosting"
	case "campus":
		return "education"
	case "isp", "business", "education", "government", "banking", "other":
		return kind
	default:
		return ""
	}
}

func nodeProtocolTag(scheme string) string {
	return map[string]string{
		"hysteria2": "Hysteria2", "anytls": "AnyTLS", "tuic": "TUIC",
		"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "ss": "Shadowsocks",
	}[scheme]
}

func networkTags(profile node.Profile, geo nodeGeo) []string {
	tags := make([]string, 0, 4)
	if country := normalizeCountryCode(geo.CountryCode); country != "" {
		tags = append(tags, country)
	}
	asn, company := normalizeISPType(geo.ASNType), normalizeISPType(geo.CompanyType)
	if asn != "" && company != "" {
		switch {
		case asn == "isp" && company == "isp":
			tags = append(tags, "双ISP")
		case asn == "isp" || company == "isp":
			tags = append(tags, "单ISP")
		}
		switch {
		case asn == "hosting" && company == "hosting":
			tags = append(tags, "双IDC")
		case asn == "hosting" || company == "hosting":
			tags = append(tags, "单IDC")
		}
	}
	if protocol := nodeProtocolTag(profile.Scheme); protocol != "" {
		tags = append(tags, protocol)
	}
	return tags
}
