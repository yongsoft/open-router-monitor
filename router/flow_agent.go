package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type endpoint struct {
	src   string
	dst   string
	sport int
	dport int
	bytes uint64
}

type flowState struct {
	up     uint64
	down   uint64
	first  int64
	last   int64
	client string
	cport  int
	remote string
	rport  int
	proto  string
}

type flowDelta struct {
	Client string `json:"client"`
	CPort  int    `json:"cport"`
	Remote string `json:"remote"`
	RPort  int    `json:"rport"`
	Proto  string `json:"proto"`
	Up     uint64 `json:"up"`
	Down   uint64 `json:"down"`
}

func isLan(ip string) bool {
	return strings.HasPrefix(ip, "10.1.1.") || strings.HasPrefix(ip, "192.168.32.")
}

func isClient(ip string) bool {
	return (strings.HasPrefix(ip, "10.1.1.") || strings.HasPrefix(ip, "192.168.32.")) &&
		ip != "10.1.1.1" && ip != "192.168.32.1"
}

func parseEndpoint(line string) (string, *endpoint, *endpoint, bool) {
	toks := strings.Fields(line)
	if len(toks) < 8 || toks[0] != "ipv4" {
		return "", nil, nil, false
	}
	proto := toks[2]
	if proto != "tcp" && proto != "udp" {
		return "", nil, nil, false
	}
	eps := make([]*endpoint, 0, 2)
	var cur *endpoint
	for _, tok := range toks[5:] {
		kv := strings.SplitN(tok, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "src":
			cur = &endpoint{src: kv[1]}
			eps = append(eps, cur)
		case "dst":
			if cur != nil {
				cur.dst = kv[1]
			}
		case "sport":
			if cur != nil {
				cur.sport, _ = strconv.Atoi(kv[1])
			}
		case "dport":
			if cur != nil {
				cur.dport, _ = strconv.Atoi(kv[1])
			}
		case "bytes":
			if cur != nil {
				cur.bytes, _ = strconv.ParseUint(kv[1], 10, 64)
			}
		}
	}
	if len(eps) < 2 || eps[0].src == "" || eps[0].dst == "" || eps[1].src == "" || eps[1].dst == "" {
		return "", nil, nil, false
	}
	return proto, eps[0], eps[1], true
}

func pidIsScript(pid int, needle string) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), needle)
}

func acquireLock(lockdir string) bool {
	mypid := os.Getpid()
	for attempt := 0; attempt < 3; attempt++ {
		err := os.Mkdir(lockdir, 0755)
		if err == nil {
			_ = os.WriteFile(lockdir+"/pid", []byte(strconv.Itoa(mypid)), 0644)
			return true
		}
		pid := 0
		if data, err := os.ReadFile(lockdir + "/pid"); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if pid > 0 && pid != mypid && pidIsScript(pid, "flow_agent") {
			return false
		}
		_ = os.RemoveAll(lockdir)
	}
	return false
}

func writePidFile(path string) {
	_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0644)
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: flow_agent <mac-ip> <telemetry-port>")
		os.Exit(1)
	}
	host := os.Args[1]
	port := os.Args[2]
	lockdir := "/tmp/router-monitor-flow.lock"
	pidfile := "/tmp/router-monitor-flow.pid"
	if !acquireLock(lockdir) {
		os.Exit(0)
	}
	writePidFile(pidfile)

	_ = os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_acct", []byte("1\n"), 0644)

	addr, err := net.ResolveUDPAddr("udp", host+":"+port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "udp resolve failed:", err)
		os.Exit(1)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "udp dial failed:", err)
		os.Exit(1)
	}
	defer conn.Close()

	flows := make(map[string]*flowState)
	firstPoll := true
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	var pending []flowDelta

	sendItems := func(ts int64, items []flowDelta) {
		if len(items) == 0 {
			return
		}
		const maxItems = 60
		for len(items) > 0 {
			n := len(items)
			if n > maxItems {
				n = maxItems
			}
			chunk := items[:n]
			items = items[n:]
			payload, err := json.Marshal(map[string]interface{}{
				"t":     "flow",
				"ts":    ts,
				"items": chunk,
			})
			if err != nil {
				continue
			}
			if len(payload) > 60000 {
				for _, it := range chunk {
					one, _ := json.Marshal(map[string]interface{}{
						"t": "flow", "ts": ts, "items": []flowDelta{it},
					})
					if len(one) <= 60000 {
						_, _ = conn.Write(append(one, '\n'))
					}
				}
			} else {
				_, _ = conn.Write(append(payload, '\n'))
			}
		}
	}

	for {
		now := time.Now().Unix()
		present := make(map[string]bool)
		var items []flowDelta
		f, err := os.Open("/proc/net/nf_conntrack")
		if err == nil {
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
			for scanner.Scan() {
				line := scanner.Text()
				proto, e1, e2, ok := parseEndpoint(line)
				if !ok {
					continue
				}
				var ce, re *endpoint
				if isClient(e1.src) && !isLan(e1.dst) {
					ce, re = e1, e2
				} else if isClient(e2.src) && !isLan(e2.dst) {
					ce, re = e2, e1
				}
				if ce == nil || re == nil {
					continue
				}
				key := proto + "|" + e1.src + "|" + strconv.Itoa(e1.sport) + "|" + e1.dst + "|" + strconv.Itoa(e1.dport)
				present[key] = true
				var up, down uint64
				if ce == e1 {
					up, down = ce.bytes, re.bytes
				} else {
					up, down = ce.bytes, re.bytes
				}
				st, exists := flows[key]
				if !exists {
					st = &flowState{
						up: up, down: down, first: now, last: now,
						client: ce.src, cport: ce.sport, remote: ce.dst, rport: ce.dport, proto: proto,
					}
					flows[key] = st
					if !firstPoll && (up > 0 || down > 0) {
						items = append(items, flowDelta{
							Client: st.client, CPort: st.cport, Remote: st.remote, RPort: st.rport,
							Proto: st.proto, Up: up, Down: down,
						})
					}
					continue
				}
				var dUp, dDown uint64
				if up > st.up {
					dUp = up - st.up
				}
				if down > st.down {
					dDown = down - st.down
				}
				st.up = up
				st.down = down
				st.last = now
				st.client = ce.src
				st.cport = ce.sport
				st.remote = ce.dst
				st.rport = ce.dport
				if dUp > 0 || dDown > 0 {
					items = append(items, flowDelta{
						Client: st.client, CPort: st.cport, Remote: st.remote, RPort: st.rport,
						Proto: st.proto, Up: dUp, Down: dDown,
					})
				}
			}
			f.Close()
		}
		for key, st := range flows {
			if !present[key] && now-st.last > 180 {
				delete(flows, key)
			}
		}
		if len(pending) > 0 {
			pending = append(pending, items...)
			items = pending
			pending = nil
		}
		sendItems(now, items)
		firstPoll = false
		<-ticker.C
	}
}
