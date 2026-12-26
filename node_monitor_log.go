package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	nodeMonitorMaxBytes  = 10 * 1024 * 1024 // 10MB per file, keep 1 rotated backup (.1)
	nodeMonitorQueueSize = 4096
)

type nodeWindowStats struct {
	upstream  string
	tcpOK     int64
	tcpFail   int64
	dialMsSum int64
	dialMsMax int64
	dnsOK     int64
	dnsFail   int64
	dnsMsSum  int64
	dnsMsMax  int64
	sniFail   int64
}

type nodeMonitorLogger struct {
	path   string
	store  *store
	ch     chan string
	stopCh chan struct{}
	doneCh chan struct{}

	mu     sync.Mutex
	stats  map[string]*nodeWindowStats // routeKey -> current 1m window stats
	names  map[string]string           // routeKey -> node name cache
	exits  map[string]string           // routeKey -> exit IP cache
	loaded time.Time
}

func startNodeMonitorLogger(s *store, dataDir string) *nodeMonitorLogger {
	if dataDir == "" {
		return nil
	}
	l := &nodeMonitorLogger{
		path:   filepath.Join(dataDir, "node-monitor.log"),
		store:  s,
		ch:     make(chan string, nodeMonitorQueueSize),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
		stats:  make(map[string]*nodeWindowStats),
		names:  make(map[string]string),
		exits:  make(map[string]string),
	}
	l.refreshMetadata()
	go l.run()
	l.emit("[MONITOR] started file=%s", l.path)
	return l
}

func (l *nodeMonitorLogger) close() {
	if l == nil {
		return
	}
	close(l.stopCh)
	<-l.doneCh
}

func (l *nodeMonitorLogger) emit(format string, args ...any) {
	if l == nil {
		return
	}
	line := time.Now().Format("2006-01-02 15:04:05.000") + " " + fmt.Sprintf(format, args...) + "\n"
	select {
	case l.ch <- line:
	default:
		// Never block hot forwarding path if log queue is full.
	}
}

func (l *nodeMonitorLogger) refreshMetadata() {
	if l == nil || l.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rows, err := l.store.db.QueryContext(ctx, `
		SELECT rn.route_key, COALESCE(n.name, ''), COALESCE(e.exit_ip, '')
		FROM relay_nodes rn
		LEFT JOIN nodes n ON n.id = rn.node_id
		LEFT JOIN node_exit_ips e ON e.node_id = rn.node_id
	`)
	if err != nil {
		return
	}
	defer rows.Close()
	names := make(map[string]string)
	exits := make(map[string]string)
	for rows.Next() {
		var key, name, ip string
		if rows.Scan(&key, &name, &ip) == nil && key != "" {
			if name != "" {
				names[key] = name
			}
			if ip != "" {
				exits[key] = ip
			}
		}
	}
	l.mu.Lock()
	l.names = names
	l.exits = exits
	l.loaded = time.Now()
	l.mu.Unlock()
}

func (l *nodeMonitorLogger) label(routeKey string) (name, exitIP string) {
	if l == nil {
		return routeKey, ""
	}
	l.mu.Lock()
	name = l.names[routeKey]
	exitIP = l.exits[routeKey]
	l.mu.Unlock()
	if name == "" {
		if len(routeKey) > 8 {
			name = routeKey[:8]
		} else {
			name = routeKey
		}
	}
	return name, exitIP
}

func (l *nodeMonitorLogger) getOrCreateLocked(routeKey, upstream string) *nodeWindowStats {
	st := l.stats[routeKey]
	if st == nil {
		if len(l.stats) >= 2048 {
			return nil
		}
		st = &nodeWindowStats{upstream: upstream}
		l.stats[routeKey] = st
	} else if upstream != "" && st.upstream == "" {
		st.upstream = upstream
	}
	return st
}

func (l *nodeMonitorLogger) recordTCP(routeKey, upstream, target string, d time.Duration, err error) {
	if l == nil {
		return
	}
	ms := d.Milliseconds()
	l.mu.Lock()
	if st := l.getOrCreateLocked(routeKey, upstream); st != nil {
		if err != nil {
			st.tcpFail++
		} else {
			st.tcpOK++
			st.dialMsSum += ms
			if ms > st.dialMsMax {
				st.dialMsMax = ms
			}
		}
	}
	l.mu.Unlock()

	if err != nil {
		name, exitIP := l.label(routeKey)
		l.emit("[RELAY-TCP] node=%s exit_ip=%s upstream=%s target=%s status=fail ms=%d err=%q",
			name, exitIP, upstream, target, ms, err.Error())
	} else if ms >= 2000 {
		name, exitIP := l.label(routeKey)
		l.emit("[RELAY-TCP] node=%s exit_ip=%s upstream=%s target=%s status=slow ms=%d",
			name, exitIP, upstream, target, ms)
	}
}

func (l *nodeMonitorLogger) recordDNS(routeKey, peerIP, qname, endpoint string, d time.Duration, fallback bool, err error) {
	if l == nil {
		return
	}
	ms := d.Milliseconds()
	l.mu.Lock()
	if st := l.getOrCreateLocked(routeKey, ""); st != nil {
		if err != nil {
			st.dnsFail++
		} else {
			st.dnsOK++
			st.dnsMsSum += ms
			if ms > st.dnsMsMax {
				st.dnsMsMax = ms
			}
		}
	}
	l.mu.Unlock()

	if err != nil {
		name, exitIP := l.label(routeKey)
		l.emit("[WG-DNS] node=%s exit_ip=%s peer=%s qname=%s endpoint=%s status=fail ms=%d err=%q",
			name, exitIP, peerIP, qname, endpoint, ms, err.Error())
	} else if fallback || ms >= 1500 {
		name, exitIP := l.label(routeKey)
		status := "slow"
		if fallback {
			status = "fallback"
		}
		l.emit("[WG-DNS] node=%s exit_ip=%s peer=%s qname=%s endpoint=%s status=%s ms=%d",
			name, exitIP, peerIP, qname, endpoint, status, ms)
	}
}

func (l *nodeMonitorLogger) recordSNIFail(routeKey, peerIP, dst string, d time.Duration, err error) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if st := l.getOrCreateLocked(routeKey, ""); st != nil {
		st.sniFail++
	}
	l.mu.Unlock()

	name, exitIP := l.label(routeKey)
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	l.emit("[WG-SNI] node=%s exit_ip=%s peer=%s dst=%s status=fail ms=%d err=%q",
		name, exitIP, peerIP, dst, d.Milliseconds(), errStr)
}

func (l *nodeMonitorLogger) recordExitIPChange(routeKey, oldIP, newIP string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.exits[routeKey] = newIP
	l.mu.Unlock()
	name, _ := l.label(routeKey)
	l.emit("[EXIT-IP] node=%s changed %s -> %s", name, oldIP, newIP)
}

func (l *nodeMonitorLogger) flushSummary() {
	l.refreshMetadata()
	l.mu.Lock()
	if len(l.stats) == 0 {
		l.mu.Unlock()
		return
	}
	snap := l.stats
	l.stats = make(map[string]*nodeWindowStats)
	l.mu.Unlock()

	keys := make([]string, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := snap[k]
		name, exitIP := l.label(k)
		var avgDial, avgDNS int64
		if st.tcpOK > 0 {
			avgDial = st.dialMsSum / st.tcpOK
		}
		if st.dnsOK > 0 {
			avgDNS = st.dnsMsSum / st.dnsOK
		}
		l.emit("[NODE-STAT] node=%s exit_ip=%s upstream=%s tcp_ok=%d tcp_fail=%d avg_dial_ms=%d max_dial_ms=%d dns_ok=%d dns_fail=%d avg_dns_ms=%d max_dns_ms=%d sni_fail=%d",
			name, exitIP, st.upstream,
			st.tcpOK, st.tcpFail, avgDial, st.dialMsMax,
			st.dnsOK, st.dnsFail, avgDNS, st.dnsMsMax,
			st.sniFail)
	}
}

func (l *nodeMonitorLogger) openFile() (*os.File, int64) {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, 0
	}
	info, err := f.Stat()
	if err != nil {
		return f, 0
	}
	return f, info.Size()
}

func (l *nodeMonitorLogger) run() {
	defer close(l.doneCh)
	f, size := l.openFile()
	defer func() {
		if f != nil {
			f.Close()
		}
	}()

	writeLine := func(line string) {
		if f == nil {
			f, size = l.openFile()
			if f == nil {
				return
			}
		}
		if size+int64(len(line)) > nodeMonitorMaxBytes {
			f.Close()
			_ = os.Rename(l.path, l.path+".1")
			f, size = l.openFile()
			if f == nil {
				return
			}
		}
		n, err := f.WriteString(line)
		if err == nil {
			size += int64(n)
		}
	}

	summaryTick := time.NewTicker(60 * time.Second)
	defer summaryTick.Stop()

	for {
		select {
		case line := <-l.ch:
			writeLine(line)
		case <-summaryTick.C:
			l.flushSummary()
		case <-l.stopCh:
			l.flushSummary()
			for {
				select {
				case line := <-l.ch:
					writeLine(line)
				default:
					return
				}
			}
		}
	}
}

// extractDNSQName extracts the first question domain name from a raw DNS query for logging.
func extractDNSQName(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	name, _, ok := skipDNSName(msg, 12)
	if !ok {
		return ""
	}
	return strings.TrimSuffix(name, ".")
}
