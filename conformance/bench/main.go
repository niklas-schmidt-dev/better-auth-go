//go:build linux

// Command bench compares this server with the TypeScript one under load. run.sh
// starts it with a database; README.md explains the method.
package main

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

const secret = "benchmark-secret-benchmark-secret-01"

var (
	dsn       = flag.String("postgres", "", "connection string of an empty database")
	goServer  = flag.String("go", "", "path of the Go server")
	script    = flag.String("script", "", "path of server.mjs")
	node      = flag.String("node", "node", "Node.js, or empty to leave it out")
	bun       = flag.String("bun", "", "Bun, or empty to leave it out")
	cpus      = flag.String("cpus", "0", "processors of the servers, as for taskset")
	cores     = flag.Int("cores", 1, "number of these processors")
	rounds    = flag.Int("rounds", 3, "how often everything is measured")
	warmup    = flag.Duration("warmup", 2*time.Second, "load before each measurement")
	duration  = flag.Duration("duration", 5*time.Second, "length of each measurement, twice that for passwords")
	conns     = flag.Int("conns", 0, "connections of the load generator, 32 per core by default")
	only      = flag.String("only", "", "scenarios to run, separated by semicolons")
	starts    = flag.Int("starts", 0, "measure this many starts of each server and nothing else")
	output    = flag.String("json", "", "file for the results")
	fixedLoad = flag.Bool("fixed", true, "also measure latency with the same number of requests for each server")
)

// target is a running server.
type target struct {
	Name string
	addr string
	cmd  *exec.Cmd
}

func start(name, addr string, workers int, onCPUs bool, env []string, argv ...string) (*target, error) {
	if onCPUs {
		argv = append([]string{"taskset", "-c", *cpus}, argv...)
	}
	t := &target{Name: name, addr: addr, cmd: exec.Command(argv[0], argv[1:]...)}
	_, port, _ := strings.Cut(addr, ":")
	t.cmd.Env = append(os.Environ(), "NODE_ENV=production", "DATABASE_URL="+*dsn, "SECRET="+secret, "PORT="+port,
		"WORKERS="+strconv.Itoa(workers), "POOL="+strconv.Itoa(10**cores/workers))
	t.cmd.Env = append(t.cmd.Env, env...)
	t.cmd.Stdout, t.cmd.Stderr = os.Stderr, os.Stderr
	t.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} // servers end with this program
	if err := t.cmd.Start(); err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		if c, err := dial(addr); err == nil {
			status, _, err := c.do(request{raw: get("/api/auth/ok", "")})
			c.Close()
			if err == nil && status == 200 {
				return t, nil
			}
		}
		if time.Now().After(deadline) {
			t.stop()
			return nil, fmt.Errorf("%s did not start", name)
		}
	}
}

func (t *target) stop() {
	_ = t.cmd.Process.Kill()
	_ = t.cmd.Wait()
}

// starters returns how to start each server that takes part.
func starters() []func(port int) (*target, error) {
	addr := func(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
	out := []func(int) (*target, error){
		func(port int) (*target, error) { return start("Go", addr(port), 1, true, nil, *goServer) },
	}
	for _, js := range []struct{ name, path string }{{"Node.js", *node}, {"Bun", *bun}} {
		if js.path == "" {
			continue
		}
		out = append(out, func(port int) (*target, error) { return start(js.name, addr(port), 1, true, nil, js.path, *script) })
		if *cores > 1 && js.name == "Node.js" {
			out = append(out, func(port int) (*target, error) {
				return start(fmt.Sprintf("%s, %d processes", js.name, *cores), addr(port), *cores, true, nil, js.path, *script)
			})
		}
	}
	return out
}

// result is one measurement of one scenario on one server.
type result struct {
	Scenario  string  `json:"scenario"`
	Server    string  `json:"server"`
	Round     int     `json:"round"`
	Rate      float64 `json:"rate,omitzero"` // requested, or 0 for as many as possible
	PerSecond float64 `json:"perSecond"`
	CPU       float64 `json:"cpuMicros"` // processor time per request
	Busy      float64 `json:"busy"`      // processors in use
	P50       float64 `json:"p50Millis"`
	P99       float64 `json:"p99Millis"`
	Failed    int     `json:"failed"`
}

type report struct {
	Cores   int                  `json:"cores"`
	Results []result             `json:"results,omitzero"`
	Starts  map[string][]float64 `json:"startMillis,omitzero"`
	Idle    map[string]float64   `json:"idleMiB,omitzero"`
	Loaded  map[string]float64   `json:"loadedMiB,omitzero"`
}

func main() {
	log.SetFlags(log.Ltime)
	flag.Parse()
	if *conns == 0 {
		*conns = 32 * *cores
	}
	// The kernel sends the signal for the servers when the thread that started them
	// ends, so this one must not.
	runtime.LockOSThread()
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	data, err := seed(ctx)
	if err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	out := report{Cores: *cores, Idle: map[string]float64{}, Loaded: map[string]float64{}}
	if *starts > 0 {
		out.Starts = map[string][]float64{}
		for i := range *starts + 1 {
			for j, start := range starters() {
				begin := time.Now()
				t, err := start(4100 + j)
				if err != nil {
					return err
				}
				took := time.Since(begin)
				t.stop()
				if i > 0 { // the first start reads the files from disk
					out.Starts[t.Name] = append(out.Starts[t.Name], took.Seconds()*1000)
				}
			}
		}
		for name, all := range out.Starts {
			fmt.Printf("%s starts in %.0f ms\n", name, median(all))
		}
		return save(out)
	}

	var targets []*target
	defer func() {
		for _, t := range targets {
			t.stop()
		}
	}()
	for i, start := range starters() {
		t, err := start(4100 + i)
		if err != nil {
			return err
		}
		targets = append(targets, t)
	}
	time.Sleep(time.Second)
	for _, t := range targets {
		out.Idle[t.Name] = memory(t.cmd.Process.Pid)
	}
	all, err := scenarios(data, targets[0].addr)
	if err != nil {
		return err
	}
	if *only != "" {
		all = slices.DeleteFunc(all, func(s scenario) bool { return !slices.Contains(strings.Split(*only, ";"), s.name) })
	}
	for round := range *rounds {
		for _, s := range all {
			log.Printf("round %d, %s", round+1, s.name)
			slowest := 0.0
			for i := range targets {
				t := targets[(i+round)%len(targets)] // nobody is always first
				r, err := measure(t, s, 0)
				if err != nil {
					return fmt.Errorf("%s on %s: %w", s.name, t.Name, err)
				}
				r.Round = round
				out.Results = append(out.Results, r)
				if slowest == 0 || r.PerSecond < slowest {
					slowest = r.PerSecond
				}
			}
			if !*fixedLoad || s.conns > 0 { // too few passwords a second for a p99
				continue
			}
			for i := range targets {
				t := targets[(i+round)%len(targets)]
				r, err := measure(t, s, slowest/2)
				if err != nil {
					return fmt.Errorf("%s on %s: %w", s.name, t.Name, err)
				}
				r.Round = round
				out.Results = append(out.Results, r)
			}
		}
	}
	for _, t := range targets {
		out.Loaded[t.Name] = memory(t.cmd.Process.Pid)
	}
	print(out, all, targets)
	return save(out)
}

func save(r report) error {
	if *output == "" {
		return nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return os.WriteFile(*output, data, 0o644)
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	v = slices.Sorted(slices.Values(v))
	return (v[(len(v)-1)/2] + v[len(v)/2]) / 2
}

func print(r report, all []scenario, targets []*target) {
	of := func(s scenario, t *target, fixed bool, value func(result) float64) (mid, low, high float64) {
		var v []float64
		for _, x := range r.Results {
			if x.Scenario == s.name && x.Server == t.Name && (x.Rate > 0) == fixed {
				v = append(v, value(x))
			}
		}
		if len(v) == 0 {
			return 0, 0, 0
		}
		return median(v), slices.Min(v), slices.Max(v)
	}
	fmt.Printf("\n%-22s %-22s %10s %19s %10s %6s | %8s %8s %8s %6s\n", "scenario", "server", "req/s", "lowest to highest", "CPU µs", "cores", "at req/s", "p50 ms", "p99 ms", "failed")
	for _, s := range all {
		for _, t := range targets {
			rate, low, high := of(s, t, false, func(x result) float64 { return x.PerSecond })
			cpu, _, _ := of(s, t, false, func(x result) float64 { return x.CPU })
			busy, _, _ := of(s, t, false, func(x result) float64 { return x.Busy })
			at, _, _ := of(s, t, true, func(x result) float64 { return x.PerSecond })
			p50, _, _ := of(s, t, true, func(x result) float64 { return x.P50 })
			p99, _, _ := of(s, t, true, func(x result) float64 { return x.P99 })
			_, _, failed := of(s, t, false, func(x result) float64 { return float64(x.Failed) })
			fmt.Printf("%-22s %-22s %10.0f %9.0f %9.0f %10.0f %6.2f | %8.0f %8.2f %8.2f %6.0f\n", s.name, t.Name, rate, low, high, cpu, busy, at, p50, p99, failed)
		}
	}
	for _, t := range targets {
		fmt.Printf("%s: %.0f MiB after the start, %.0f MiB after the load\n", t.Name, r.Idle[t.Name], r.Loaded[t.Name])
	}
}

// descendants returns the processes below and including pid.
func descendants(pid int) []int {
	pids := []int{pid}
	for i := 0; i < len(pids); i++ {
		tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pids[i]))
		for _, task := range tasks {
			children, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/children", pids[i], task.Name()))
			for _, c := range strings.Fields(string(children)) {
				if n, err := strconv.Atoi(c); err == nil {
					pids = append(pids, n)
				}
			}
		}
	}
	return pids
}

// processorTime returns how long the processors of the servers have worked since
// the start of the machine. The time of the process alone would leave out what the
// kernel does for its connections.
func processorTime() (time.Duration, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	numbers, err := processors(*cpus)
	if err != nil {
		return 0, err
	}
	ticks := 0
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if n, err := strconv.Atoi(strings.TrimPrefix(f[0], "cpu")); err != nil || !slices.Contains(numbers, n) {
			continue
		}
		for i, v := range f[1:9] { // user nice system idle iowait irq softirq steal
			if n, _ := strconv.Atoi(v); i != 3 && i != 4 {
				ticks += n
			}
		}
	}
	return time.Duration(ticks) * 10 * time.Millisecond, nil // USER_HZ is 100 on Linux
}

// processors reads a list such as "0-3,8".
func processors(list string) ([]int, error) {
	var out []int
	for part := range strings.SplitSeq(list, ",") {
		first, last, ok := strings.Cut(part, "-")
		if !ok {
			last = first
		}
		from, err := strconv.Atoi(first)
		if err != nil {
			return nil, err
		}
		to, err := strconv.Atoi(last)
		if err != nil {
			return nil, err
		}
		for n := from; n <= to; n++ {
			out = append(out, n)
		}
	}
	return out, nil
}

// memory returns the MiB of the processes; what they share counts once.
func memory(pid int) float64 {
	total := 0
	for _, pid := range descendants(pid) {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", pid))
		for line := range strings.Lines(string(data)) {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "Pss:" {
				n, _ := strconv.Atoi(f[1])
				total += n
			}
		}
	}
	return float64(total) / 1024
}

func openDatabase(ctx context.Context) (*pgx.Conn, error) {
	return pgx.Connect(ctx, cmp.Or(*dsn, os.Getenv("DATABASE_URL")))
}
