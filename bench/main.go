// bench is the backend, the load generator and the judge of the benchmark. See run.sh.
//
//	bench backend ADDR                       serves /N with N bytes, and takes uploads
//	bench load NAME URL PID CONNS KIND SECS  prints one line of JSON
//	bench cost < lines                       prints what each server needs for a fixed rate
//	bench judge OURS THEIRS < lines          prints a table, and fails unless OURS wins every row
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func check(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// head reads a message head and returns its first line, content length and whether it asks to close.
func head(r *bufio.Reader) (first string, length int, closes bool, err error) {
	for n := 0; ; n++ {
		line, e := r.ReadSlice('\n')
		if e != nil {
			return "", 0, false, e
		}
		line = bytes.TrimRight(line, "\r\n")
		if n == 0 {
			first = string(line)
			continue
		}
		if len(line) == 0 {
			return
		}
		if len(line) > 15 && (line[0] == 'c' || line[0] == 'C') && bytes.EqualFold(line[:15], []byte("content-length:")) {
			length, err = strconv.Atoi(string(bytes.TrimSpace(line[15:])))
			if err != nil {
				return
			}
		}
		if len(line) > 11 && bytes.EqualFold(line[:11], []byte("connection:")) {
			closes = bytes.EqualFold(bytes.TrimSpace(line[11:]), []byte("close"))
		}
	}
}

func backend(addr string) {
	l, e := net.Listen("tcp", addr)
	check(e)
	var ready sync.Map
	for {
		c, e := l.Accept()
		check(e)
		go func() {
			defer c.Close()
			r := bufio.NewReaderSize(c, 65536)
			for {
				first, length, closes, e := head(r)
				if e != nil {
					return
				}
				if _, e = io.CopyN(io.Discard, r, int64(length)); e != nil {
					return
				}
				path := strings.Split(first, " ")[1]
				out, ok := ready.Load(path)
				if !ok {
					n, _ := strconv.Atoi(path[1:])
					out = append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: origin\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", n)), bytes.Repeat([]byte("x"), n)...)
					ready.Store(path, out)
				}
				if _, e = c.Write(out.([]byte)); e != nil || closes {
					return
				}
			}
		}()
	}
}

type mark struct {
	cpu float64
	kib int
}

// pss returns the KiB of memory that a process uses, with memory that it shares split between those who share it.
func pss(pid string) int {
	b, e := os.ReadFile("/proc/" + pid + "/smaps_rollup")
	check(e)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "Pss:" {
			n, e := strconv.Atoi(f[1])
			check(e)
			return n
		}
	}
	check(fmt.Errorf("no Pss for process %s", pid))
	return 0
}

// usage sums CPU seconds and memory in KiB over a process and its children.
func usage(root string) (m mark) {
	dirs, _ := os.ReadDir("/proc")
	kids := map[string][]string{}
	stat := map[string][]string{}
	for _, d := range dirs {
		b, e := os.ReadFile("/proc/" + d.Name() + "/stat")
		if e != nil {
			continue
		}
		s := string(b)
		f := strings.Fields(s[strings.LastIndex(s, ")")+1:])
		stat[d.Name()] = f
		kids[f[1]] = append(kids[f[1]], d.Name())
	}
	if stat[root] == nil {
		check(fmt.Errorf("the server is gone"))
	}
	todo := []string{root}
	for len(todo) > 0 {
		p := todo[0]
		todo = append(todo[1:], kids[p]...)
		u, _ := strconv.Atoi(stat[p][11])
		k, _ := strconv.Atoi(stat[p][12])
		m.cpu += float64(u+k) / 100
		m.kib += pss(p)
	}
	return
}

type result struct {
	Name, Test            string
	RPS, PerCPU, P50, P99 float64
	// How many processors were busy on average.
	CPUs       float64
	MB, Errors int
}

// load runs one test. KIND is keep/N, new/N or post/N: N bytes down over open connections, over a new
// connection each, or N bytes up. Or it is api/N: N requests a second in all, as a REST service gets them. Of five,
// four fetch 1 KB of JSON, and one sends 512 bytes and gets 256.
func load(name, target, pid string, conns int, kind string, secs float64) {
	u, e := url.Parse(target)
	check(e)
	parts := strings.Split(kind, "/")
	size, e := strconv.Atoi(parts[1])
	check(e)
	req := []byte("GET /" + parts[1] + " HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench\r\nAccept: */*\r\n\r\n")
	if parts[0] == "new" {
		req = []byte("GET /" + parts[1] + " HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench\r\nAccept: */*\r\nConnection: close\r\n\r\n")
	}
	want := size
	reqs, wants := [][]byte{}, []int{}
	if parts[0] == "api" {
		// Headers like those of an ordinary client, with a token of the usual size.
		common := " HTTP/1.1\r\nHost: localhost\r\nUser-Agent: example-client/2.1\r\nAccept: application/json\r\nAccept-Encoding: gzip\r\nAuthorization: Bearer " + strings.Repeat("a1B2", 60) + "\r\nX-Request-ID: 7f9c24e8-3b12-4a5e-9d41-0c6b8f2e1a77\r\n"
		get := []byte("GET /1024" + common + "\r\n")
		post := append([]byte("POST /256"+common+"Content-Type: application/json\r\nContent-Length: 512\r\n\r\n"), bytes.Repeat([]byte("y"), 512)...)
		reqs, wants = [][]byte{get, get, post, get, get}, []int{1024, 1024, 256, 1024, 1024}
	}
	if parts[0] == "post" {
		want = 2
		req = append([]byte("POST /2 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench\r\nContent-Length: "+parts[1]+"\r\n\r\n"), bytes.Repeat([]byte("y"), size)...)
	}
	dial := func() (net.Conn, *bufio.Reader, error) {
		c, e := net.DialTimeout("tcp", u.Host, 10*time.Second)
		if e != nil {
			return nil, nil, e
		}
		if u.Scheme == "https" {
			c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", MinVersion: tls.VersionTLS13})
		}
		return c, bufio.NewReaderSize(c, 65536), nil
	}
	one := func(c net.Conn, r *bufio.Reader, req []byte, want int) error {
		c.SetDeadline(time.Now().Add(20 * time.Second))
		if _, e := c.Write(req); e != nil {
			return e
		}
		first, n, _, e := head(r)
		if e != nil {
			return e
		}
		if !strings.HasPrefix(first, "HTTP/1.1 200 ") || n != want {
			return fmt.Errorf("%q with %d bytes", first, n)
		}
		_, e = io.CopyN(io.Discard, r, int64(n))
		return e
	}
	// 0 warming up, 1 measuring, 2 done.
	var phase int32
	var mu sync.Mutex
	var all []float64
	errors := 0
	var why error
	var open, wg sync.WaitGroup
	gate := make(chan bool, 64)
	for i := 0; i < conns; i++ {
		i := i
		open.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var c net.Conn
			var r *bufio.Reader
			var mine []float64
			bad := 0
			var last error
			req, want, count := req, want, i
			turn := func() {
				if len(reqs) > 0 {
					req, want = reqs[count%len(reqs)], wants[count%len(reqs)]
					count++
				}
				if c == nil {
					if c, r, last = dial(); last != nil {
						bad++
						c = nil
						time.Sleep(5 * time.Millisecond)
						return
					}
				}
				if e := one(c, r, req, want); e != nil {
					bad++
					last = e
					c.Close()
					c = nil
				} else if parts[0] == "new" {
					c.Close()
					c = nil
				}
			}
			gate <- true
			turn()
			<-gate
			open.Done()
			// With a fixed rate each connection has its own times. A request that is late counts from when it was due.
			every := time.Duration(0)
			due := time.Now()
			if parts[0] == "api" {
				every = time.Duration(float64(conns) / float64(size) * 1e9)
				due = due.Add(every * time.Duration(i) / time.Duration(conns))
			}
			for atomic.LoadInt32(&phase) < 2 {
				t := time.Now()
				if every > 0 {
					time.Sleep(time.Until(due))
					t = due
					due = due.Add(every)
				}
				in := atomic.LoadInt32(&phase) == 1
				b := bad
				turn()
				if in && b == bad {
					mine = append(mine, float64(time.Since(t).Microseconds()))
				}
			}
			if c != nil {
				c.Close()
			}
			mu.Lock()
			all = append(all, mine...)
			errors += bad
			if bad > 0 {
				why = last
			}
			mu.Unlock()
		}()
	}
	open.Wait()
	time.Sleep(700 * time.Millisecond)
	a, t := usage(pid), time.Now()
	atomic.StoreInt32(&phase, 1)
	time.Sleep(time.Duration(secs * 1e9))
	b, took := usage(pid), time.Since(t).Seconds()
	atomic.StoreInt32(&phase, 2)
	wg.Wait()
	sort.Float64s(all)
	res := result{Name: name, Test: fmt.Sprintf("%s %s x%d", u.Scheme, kind, conns), MB: b.kib / 1024, Errors: errors}
	if n := len(all); n > 0 {
		res.RPS, res.PerCPU = float64(n)/took, float64(n)/(b.cpu-a.cpu+0.001)
		res.CPUs = (b.cpu - a.cpu) / took
		res.P50, res.P99 = all[n/2]/1000, all[n*99/100]/1000
	}
	if why != nil {
		fmt.Fprintln(os.Stderr, name, res.Test, why)
	}
	json.NewEncoder(os.Stdout).Encode(res)
}

// median of several rounds of one test.
func median(v []float64) float64 {
	sort.Float64s(v)
	if len(v) == 0 {
		return 0
	}
	return v[len(v)/2]
}

func judge(ours, theirs string) {
	rows := map[string]map[string][]result{}
	var tests []string
	d := json.NewDecoder(os.Stdin)
	for {
		var r result
		if e := d.Decode(&r); e == io.EOF {
			break
		} else {
			check(e)
		}
		if rows[r.Test] == nil {
			rows[r.Test] = map[string][]result{}
			tests = append(tests, r.Test)
		}
		rows[r.Test][r.Name] = append(rows[r.Test][r.Name], r)
	}
	pick := func(rs []result, f func(result) float64) float64 {
		var v []float64
		for _, r := range rs {
			v = append(v, f(r))
		}
		return median(v)
	}
	fmt.Printf("%-26s %21s %21s %17s %11s %7s\n", "", "requests/s", "per CPU-second", "p99 ms", "MB", "")
	lost := 0
	for _, t := range tests {
		a, b := rows[t][ours], rows[t][theirs]
		if len(a) == 0 || len(b) == 0 {
			continue
		}
		get := func(f func(result) float64) (float64, float64) { return pick(a, f), pick(b, f) }
		r1, r2 := get(func(r result) float64 { return r.RPS })
		c1, c2 := get(func(r result) float64 { return r.PerCPU })
		p1, p2 := get(func(r result) float64 { return r.P99 })
		m1, m2 := get(func(r result) float64 { return float64(r.MB) })
		e1, _ := get(func(r result) float64 { return float64(r.Errors) })
		verdict := "WIN"
		// Two per cent is what two runs of the same server differ by.
		if c1 < c2*0.98 || r1 < r2*0.98 || e1 > 0 {
			verdict = "LOSS"
			lost++
		}
		fmt.Printf("%-26s %10.0f %10.0f %10.0f %10.0f %8.2f %8.2f %5.0f %5.0f %7s\n", t, r1, r2, c1, c2, p1, p2, m1, m2, verdict)
	}
	fmt.Printf("left %s, right %s: %d of %d tests won\n", ours, theirs, len(tests)-lost, len(tests))
	if lost > 0 {
		os.Exit(1)
	}
}

// cost prints what servers need for a fixed rate.
func cost() {
	type key struct{ test, name string }
	rows := map[key][]result{}
	var order []key
	d := json.NewDecoder(os.Stdin)
	for {
		var r result
		if e := d.Decode(&r); e == io.EOF {
			break
		} else {
			check(e)
		}
		k := key{r.Test, r.Name}
		if rows[k] == nil {
			order = append(order, k)
		}
		rows[k] = append(rows[k], r)
	}
	fmt.Printf("%-24s %-14s %10s %7s %5s %7s %7s %7s\n", "", "", "requests/s", "vCPUs", "MB", "p50 ms", "p99 ms", "errors")
	for _, k := range order {
		pick := func(f func(result) float64) float64 {
			var v []float64
			for _, r := range rows[k] {
				v = append(v, f(r))
			}
			return median(v)
		}
		fmt.Printf("%-24s %-14s %10.0f %7.2f %5.0f %7.2f %7.2f %7.0f\n", k.test, k.name, pick(func(r result) float64 { return r.RPS }),
			pick(func(r result) float64 { return r.CPUs }), pick(func(r result) float64 { return float64(r.MB) }),
			pick(func(r result) float64 { return r.P50 }), pick(func(r result) float64 { return r.P99 }), pick(func(r result) float64 { return float64(r.Errors) }))
	}
}

func main() {
	a := os.Args
	switch a[1] {
	case "backend":
		backend(a[2])
	case "load":
		conns, e := strconv.Atoi(a[5])
		check(e)
		secs, e := strconv.ParseFloat(a[7], 64)
		check(e)
		load(a[2], a[3], a[4], conns, a[6], secs)
	case "cost":
		cost()
	case "judge":
		judge(a[2], a[3])
	}
}
