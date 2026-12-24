// Package sqlfake is a scripted database/sql driver for tests that need a store to
// fail, or to record a write, without a live PostgreSQL.
package sqlfake

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
)

// Rows is the scripted result of one query.
type Rows struct {
	Columns []string
	Values  [][]driver.Value
}

// DB answers every statement from its two functions, which may be called
// concurrently. A nil Query returns no rows; a nil Exec affects one row.
type DB struct {
	Query func(query string, args []any) (Rows, error)
	Exec  func(query string, args []any) error
}

// Open returns a *sql.DB backed by f.
func Open(f DB) *sql.DB { return sql.OpenDB(connector{f}) }

type connector struct{ f DB }

func (c connector) Connect(context.Context) (driver.Conn, error) { return conn(c), nil }
func (c connector) Driver() driver.Driver                        { return drv{} }

type drv struct{}

func (drv) Open(string) (driver.Conn, error) { return nil, errors.New("sqlfake: use Open") }

type conn struct{ f DB }

func (conn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("sqlfake: Prepare is not supported")
}
func (conn) Close() error              { return nil }
func (conn) Begin() (driver.Tx, error) { return tx{}, nil }

type tx struct{}

func (tx) Commit() error   { return nil }
func (tx) Rollback() error { return nil }

func values(named []driver.NamedValue) []any {
	out := make([]any, len(named))
	for i, v := range named {
		out[i] = v.Value
	}
	return out
}

func (c conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.f.Query == nil {
		return &rows{}, nil
	}
	r, err := c.f.Query(query, values(args))
	if err != nil {
		return nil, err
	}
	return &rows{r: r}, nil
}

func (c conn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.f.Exec != nil {
		if err := c.f.Exec(query, values(args)); err != nil {
			return nil, err
		}
	}
	return driver.RowsAffected(1), nil
}

type rows struct {
	r Rows
	n int
}

func (r *rows) Columns() []string { return r.r.Columns }
func (r *rows) Close() error      { return nil }
func (r *rows) Next(dest []driver.Value) error {
	if r.n >= len(r.r.Values) {
		return io.EOF
	}
	copy(dest, r.r.Values[r.n])
	r.n++
	return nil
}
