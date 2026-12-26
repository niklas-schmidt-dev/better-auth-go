package mongodb

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// commitTimeout bounds a commit, which goes on when the request is canceled.
const commitTimeout = 30 * time.Second

// Transactions only read from the primary, whatever the client prefers.
var txOptions = options.Transaction().SetReadPreference(readpref.Primary())

type txState struct {
	session *mongo.Session
	broken  atomic.Pointer[error]
	ended   bool
}

type tx struct{ runner }

func (d *driver) Begin(ctx context.Context) (db.Tx, error) {
	if d.noTransactions {
		return nil, db.ErrNoTransactions
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch ok, err := d.supportsTransactions(ctx); {
	case err != nil:
		return nil, translate(ctx, err)
	case !ok:
		return nil, db.ErrNoTransactions
	}
	// A new index has to wait for the transactions that use its collection.
	if err := d.indexes.settle(ctx); err != nil {
		return nil, err
	}
	session, err := d.db.Client().StartSession()
	if err != nil {
		return nil, translate(ctx, err)
	}
	if err := session.StartTransaction(txOptions); err != nil {
		session.EndSession(ctx)
		return nil, translate(ctx, err)
	}
	return &tx{runner{config: d.config, tx: &txState{session: session}}}, nil
}

func (c *config) supportsTransactions(ctx context.Context) (bool, error) {
	if known := c.transactions.Load(); known != nil {
		return *known, nil
	}
	var hello bson.Raw
	if err := retry(ctx, reading, func() (err error) {
		hello, err = c.db.RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Raw()
		return err
	}); err != nil {
		return false, err
	}
	set, _ := hello.Lookup("setName").StringValueOK()
	msg, _ := hello.Lookup("msg").StringValueOK()
	ok := set != "" || msg == "isdbgrid"
	c.transactions.Store(&ok)
	return ok, nil
}

func (*tx) Begin(context.Context) (db.Tx, error) {
	return nil, errors.New("mongodb: transaction already started")
}

// Commit ends the transaction in any case. When the outcome of a commit is
// unknown it asks again, since the server answers a repeated commit.
func (t *tx) Commit(ctx context.Context) error {
	if t.tx.ended {
		return errors.New("mongodb: transaction has already ended")
	}
	if err := t.tx.broken.Load(); err != nil {
		t.Rollback(ctx)
		return *err
	}
	if err := ctx.Err(); err != nil {
		t.Rollback(ctx)
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	var err error
	for wait := 5 * time.Millisecond; ; wait = min(2*wait, time.Second) {
		if err = t.tx.session.CommitTransaction(ctx); err == nil {
			t.end(ctx)
			return nil
		}
		command, ok := errors.AsType[mongo.CommandError](err)
		if !hasLabel(err, unknownCommitLabel) || ok && command.IsMaxTimeMSExpiredError() {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
			continue
		}
		break
	}
	again := hasLabel(err, transientLabel)
	if !again && !t.tx.session.TransactionRunning() {
		t.abandon(ctx)
	}
	t.end(ctx)
	if err = translate(ctx, err); again && ctx.Err() == nil {
		err = conflict(err)
	}
	return err
}

// Rollback implements [db.Tx].
func (t *tx) Rollback(ctx context.Context) error {
	if t.tx.ended {
		return nil
	}
	t.end(ctx)
	return nil
}

const abortTimeout = 5 * time.Second

// end aborts the transaction unless it was committed. When the server cannot
// be told, it does so by itself after a while.
func (t *tx) end(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
	defer cancel()
	t.tx.ended = true
	t.tx.session.EndSession(ctx)
}

// abandon aborts a transaction whose commit failed, which could otherwise hold
// its locks for a minute. The client refuses to abort after a commit, but the
// server drops the old transaction once the session starts another one.
func (t *tx) abandon(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
	defer cancel()
	var err error
	for range 2 {
		if err = t.tx.session.StartTransaction(txOptions); err != nil {
			break
		}
		err = t.db.Collection("user").FindOne(mongo.NewSessionContext(ctx, t.tx.session), nothing).Err()
		t.tx.session.AbortTransaction(ctx)
		if err == nil || errors.Is(err, mongo.ErrNoDocuments) {
			return
		}
	}
	t.log.ErrorContext(ctx, "failed to abort a transaction whose commit did not complete", "error", err)
}
