package mongodb_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// proxy sits between the client and the server. It records commands and makes
// some of them fail in ways a healthy server does not.
type proxy struct {
	mu     sync.Mutex
	seen   []bson.Raw
	faults []*fault
}

// fault applies to a command, and to its first index if that is set.
type fault struct {
	command, index string
	times          int           // how often; 0 is always
	forward        bool          // the server runs the command nevertheless
	reply          bson.D        // nil drops the connection
	hold           chan struct{} // delays the real reply instead
	before         func()        // runs first
	used           int
}

func serverError(code int32, labels ...string) bson.D {
	return bson.D{{Key: "ok", Value: 0}, {Key: "code", Value: code}, {Key: "codeName", Value: "Simulated"},
		{Key: "errmsg", Value: "simulated failure"}, {Key: "errorLabels", Value: append([]string{}, labels...)}}
}

// The client looks for a primary again soon after a failure.
func (p *proxy) client() *options.ClientOptions {
	return options.Client().SetDialer(p).SetHeartbeatInterval(500 * time.Millisecond)
}

func (p *proxy) fail(f *fault) *fault {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.faults = append(p.faults, f)
	return f
}

func (p *proxy) heal() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.faults = nil
}

// count returns how often a command ran, for a certain index if it is set.
func (p *proxy) count(command, index string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, doc := range p.seen {
		if name(doc) == command && (index == "" || indexName(doc) == index) {
			n++
		}
	}
	return n
}

func name(doc bson.Raw) string {
	e, err := doc.IndexErr(0)
	if err != nil {
		return ""
	}
	return e.Key()
}

func indexName(doc bson.Raw) string {
	s, _ := doc.Lookup("indexes", "0", "name").StringValueOK()
	return s
}

func (p *proxy) next(doc bson.Raw) *fault {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, slices.Clone(doc))
	for _, f := range p.faults {
		if f.command == name(doc) && (f.index == "" || f.index == indexName(doc)) && (f.times == 0 || f.used < f.times) {
			f.used++
			return f
		}
	}
	return nil
}

func (p *proxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: c, proxy: p, closed: make(chan struct{})}, nil
}

type proxyConn struct {
	net.Conn
	proxy   *proxy
	fault   *fault // for the reply to the last command
	request int32
	replies bytes.Buffer
	once    sync.Once
	closed  chan struct{}
}

func (c *proxyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

const opMsg = 2013

func (c *proxyConn) Write(b []byte) (int, error) {
	c.fault = nil
	if len(b) > 21 && binary.LittleEndian.Uint32(b[12:]) == opMsg {
		c.request = int32(binary.LittleEndian.Uint32(b[4:]))
		size := binary.LittleEndian.Uint32(b[21:])
		c.fault = c.proxy.next(bson.Raw(b[21 : 21+size]))
	}
	if c.fault != nil && c.fault.before != nil {
		c.fault.before()
	}
	if f := c.fault; f != nil && f.hold == nil && !f.forward {
		if f.reply == nil {
			c.Close()
			return 0, io.ErrClosedPipe
		}
		c.answer()
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *proxyConn) answer() {
	body, err := bson.Marshal(c.fault.reply)
	if err != nil {
		panic(err)
	}
	c.fault = nil
	msg := binary.LittleEndian.AppendUint32(nil, uint32(21+len(body)))
	msg = binary.LittleEndian.AppendUint32(msg, 1)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(c.request))
	msg = binary.LittleEndian.AppendUint32(msg, opMsg)
	msg = append(msg, 0, 0, 0, 0, 0)
	c.replies.Write(append(msg, body...))
}

func (c *proxyConn) Read(b []byte) (int, error) {
	if f := c.fault; f != nil {
		if f.hold != nil {
			c.fault = nil
			select {
			case <-f.hold:
			case <-c.closed:
				return 0, net.ErrClosed
			}
		} else { // replace the reply of the server
			var size [4]byte
			if _, err := io.ReadFull(c.Conn, size[:]); err != nil {
				return 0, err
			}
			if _, err := io.CopyN(io.Discard, c.Conn, int64(binary.LittleEndian.Uint32(size[:]))-4); err != nil {
				return 0, err
			}
			if f.reply == nil {
				c.Close()
				return 0, io.EOF
			}
			c.answer()
		}
	}
	if c.replies.Len() > 0 {
		return c.replies.Read(b)
	}
	return c.Conn.Read(b)
}

func TestProxy(t *testing.T) {
	t.Parallel()
	p := &proxy{}
	c := newDatabase(t, p.client()).Collection("x")
	p.fail(&fault{command: "insert", times: 1, forward: true, reply: serverError(8000)})
	if _, err := c.InsertOne(t.Context(), bson.D{}); err == nil {
		t.Error("the reply was not replaced")
	}
	if n, err := c.CountDocuments(t.Context(), bson.D{}); n != 1 || err != nil {
		t.Errorf("count = %d, %v", n, err)
	}
	if n := p.count("insert", ""); n != 1 {
		t.Errorf("%d inserts were recorded", n)
	}
}
