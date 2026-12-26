//go:build linux

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// request is written as it is, so that the load generator costs little.
type request struct {
	raw  []byte
	want string // text in the body
}

func get(path, cookies string) []byte {
	return fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: localhost:3000\r\nCookie: %s\r\n\r\n", path, cookies)
}

func post(path, cookies, body string) []byte {
	head := "POST " + path + " HTTP/1.1\r\nHost: localhost:3000\r\nOrigin: http://localhost:3000\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	if cookies != "" {
		head += "Cookie: " + cookies + "\r\n"
	}
	return []byte(head + "\r\n" + body)
}

// client is one connection.
type client struct {
	net.Conn
	r       *bufio.Reader
	body    bytes.Buffer
	cookies []string // of the last response
}

func dial(addr string) (*client, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &client{Conn: c, r: bufio.NewReaderSize(c, 16<<10)}, nil
}

// do sends a request and reads the response, which is valid until the next call.
func (c *client) do(q request) (int, []byte, error) {
	if _, err := c.Write(q.raw); err != nil {
		return 0, nil, err
	}
	c.body.Reset()
	c.cookies = c.cookies[:0]
	line, err := c.r.ReadSlice('\n')
	if err != nil {
		return 0, nil, err
	}
	if len(line) < 12 {
		return 0, nil, fmt.Errorf("status line %q", line)
	}
	status, err := strconv.Atoi(string(line[9:12]))
	if err != nil {
		return 0, nil, err
	}
	length, chunked := 0, false
	for {
		line, err := c.r.ReadSlice('\n')
		if err != nil {
			return 0, nil, err
		}
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			break
		}
		name, value, _ := bytes.Cut(line, []byte(": "))
		switch {
		case bytes.EqualFold(name, []byte("content-length")):
			if length, err = strconv.Atoi(string(value)); err != nil {
				return 0, nil, err
			}
		case bytes.EqualFold(name, []byte("transfer-encoding")):
			chunked = true
		case bytes.EqualFold(name, []byte("set-cookie")):
			pair, _, _ := bytes.Cut(value, []byte(";"))
			c.cookies = append(c.cookies, string(pair))
		}
	}
	for chunked {
		line, err := c.r.ReadSlice('\n')
		if err != nil {
			return 0, nil, err
		}
		n, err := strconv.ParseInt(string(bytes.TrimSpace(line)), 16, 32)
		if err != nil {
			return 0, nil, err
		}
		if _, err := io.CopyN(&c.body, c.r, n); err != nil {
			return 0, nil, err
		}
		if _, err := c.r.Discard(2); err != nil {
			return 0, nil, err
		}
		if n == 0 {
			break
		}
	}
	if !chunked {
		if _, err := io.CopyN(&c.body, c.r, int64(length)); err != nil {
			return 0, nil, err
		}
	}
	return status, c.body.Bytes(), nil
}

// measure sends requests of a scenario to a server, first without looking. With a
// rate, all servers get the same number of requests, and one that is late because
// the previous answer was slow counts from the moment it was due.
func measure(t *target, s scenario, rate float64) (result, error) {
	var (
		mu        sync.Mutex
		latencies []time.Duration
		failed    int
		failure   error
		wg        sync.WaitGroup
		begin     = time.Now()
		from      = begin.Add(*warmup)
		length    = *duration
		n         = *conns
	)
	if s.conns > 0 {
		n, length = s.conns**cores, 2*length
	}
	until := from.Add(length)
	for i := range n {
		c, err := dial(t.addr)
		if err != nil {
			return result{}, err
		}
		wg.Go(func() {
			defer c.Close()
			own := make([]time.Duration, 0, 1<<16)
			bad := 0
			var problem error
			every := time.Duration(0)
			if rate > 0 {
				every = time.Duration(float64(n) / rate * float64(time.Second))
			}
			due := begin.Add(every * time.Duration(i) / time.Duration(n))
			for k := i; ; k += n {
				at := time.Now()
				if every > 0 {
					if wait := due.Sub(at); wait > 0 {
						time.Sleep(wait)
						at = time.Now()
					} else {
						at = due
					}
					due = due.Add(every)
				}
				if at.After(until) {
					break
				}
				q := s.next(k)
				status, body, err := c.do(q)
				end := time.Now()
				if err != nil || status != 200 || !bytes.Contains(body, []byte(q.want)) {
					bad++
					problem = errors.Join(err, fmt.Errorf("status %d, body %.200s", status, body))
					if err != nil {
						break
					}
				}
				if at.After(from) && end.Before(until) {
					own = append(own, end.Sub(at))
				}
			}
			mu.Lock()
			defer mu.Unlock()
			latencies = append(latencies, own...)
			failed += bad
			if problem != nil {
				failure = problem
			}
		})
	}
	time.Sleep(time.Until(from))
	before, err := processorTime()
	if err != nil {
		return result{}, err
	}
	time.Sleep(time.Until(until))
	after, err := processorTime()
	if err != nil {
		return result{}, err
	}
	used := after - before
	wg.Wait()
	if failure != nil {
		return result{}, fmt.Errorf("%d requests failed: %w", failed, failure)
	}
	if len(latencies) == 0 {
		return result{}, errors.New("no request was answered")
	}
	slices.Sort(latencies)
	at := func(p float64) float64 { return latencies[int(p*float64(len(latencies)-1))].Seconds() * 1000 }
	return result{
		Scenario: s.name, Server: t.Name, Rate: rate, Failed: failed,
		PerSecond: float64(len(latencies)) / length.Seconds(),
		CPU:       float64(used.Microseconds()) / float64(len(latencies)),
		Busy:      used.Seconds() / length.Seconds(),
		P50:       at(.5), P99: at(.99),
	}, nil
}

func join(cookies []string) string { return strings.Join(cookies, "; ") }
