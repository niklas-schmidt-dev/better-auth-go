package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// pgxPool runs statements on pgx directly, with its binary protocol and
// statement cache.
type pgxPool struct {
	pool   *pgxpool.Pool
	tx     pgx.TxOptions
	single bool
}

func (p *pgxPool) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	return pgxQuery(ctx, p.pool, query, args, cols)
}

func (p *pgxPool) Exec(ctx context.Context, query string, args []any) (sqldb.Result, error) {
	return pgxExec(ctx, p.pool, query, args)
}

func (p *pgxPool) Buffer() bool { return p.single }

func (p *pgxPool) Begin(ctx context.Context, _ bool) (sqldb.TxConn, error) {
	tx, err := p.pool.BeginTx(ctx, p.tx)
	if err != nil {
		return nil, err
	}
	return &pgxTx{tx: tx}, nil
}

type pgxTx struct {
	tx   pgx.Tx
	done bool
}

func (t *pgxTx) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	return pgxQuery(ctx, t.tx, query, args, cols)
}

func (t *pgxTx) Exec(ctx context.Context, query string, args []any) (sqldb.Result, error) {
	return pgxExec(ctx, t.tx, query, args)
}

func (t *pgxTx) Commit(ctx context.Context) error {
	t.done = true
	return t.tx.Commit(ctx)
}

// Rollback also works with a canceled context. pgx would close the connection
// instead of returning it to the pool.
func (t *pgxTx) Rollback(ctx context.Context) error {
	if t.done {
		return nil
	}
	t.done = true
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// pgx closes the connection when a statement is canceled. The server then
	// rolls back by itself.
	lost := t.tx.Conn().IsClosed()
	if err := t.tx.Rollback(ctx); !lost && !errors.Is(err, pgx.ErrTxClosed) {
		return err
	}
	return nil
}

type querier interface {
	Query(ctx context.Context, query string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error)
}

func pgxExec(ctx context.Context, q querier, query string, args []any) (sqldb.Result, error) {
	tag, err := q.Exec(ctx, query, args...)
	return sqldb.Result{Affected: tag.RowsAffected()}, err
}

func pgxQuery(ctx context.Context, q querier, query string, args []any, cols []*db.Column) (db.Rows, error) {
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	out := &pgxRows{rows: rows, cols: cols}
	if out.peeked = rows.Next(); !out.peeked {
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type pgxRows struct {
	rows   pgx.Rows
	cols   []*db.Column
	peeked bool
	dest   []any    // used if there are JSON columns
	docs   [][]byte // by column
}

func (r *pgxRows) Next() bool {
	if r.peeked {
		r.peeked = false
		return true
	}
	return r.rows.Next()
}

func (r *pgxRows) Err() error { return r.rows.Err() }

func (r *pgxRows) Close() error {
	r.rows.Close()
	return r.rows.Err()
}

func isJSON(k db.Kind) bool { return k == db.KindJSON || k == db.KindStrings || k == db.KindInts }

func (r *pgxRows) Scan(dest ...any) error {
	if len(dest) != len(r.cols) {
		return fmt.Errorf("postgres: %d destinations for %d columns", len(dest), len(r.cols))
	}
	target := dest
	for i, c := range r.cols {
		if !isJSON(c.Kind) {
			continue
		}
		if r.docs == nil {
			r.docs = make([][]byte, len(dest))
			r.dest = make([]any, len(dest))
		}
		if &target[0] != &r.dest[0] {
			copy(r.dest, dest)
			target = r.dest
		}
		r.docs[i] = nil
		target[i] = &r.docs[i]
	}
	if err := r.rows.Scan(target...); err != nil {
		return err
	}
	for i, c := range r.cols {
		switch {
		case isJSON(c.Kind):
			if err := sqldb.ScanJSON(c, r.docs[i], dest[i]); err != nil {
				return err
			}
		case c.Kind == db.KindTime:
			switch d := dest[i].(type) {
			case *time.Time:
				*d = sqldb.UTC(*d)
			case **time.Time:
				if *d != nil {
					**d = sqldb.UTC(**d)
				}
			}
		}
	}
	return nil
}
