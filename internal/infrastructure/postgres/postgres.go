// Package postgres is Identity's database (design, section 08): the connection pool, the migrations
// that the binary embeds, and the stores over the queries that sqlc generates under gen/.
package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/ancyloce/contelys-cloud-libs-service/jobqueue"
	"github.com/ancyloce/contelys-cloud-libs-service/outbox"

	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/postgres/gen"
)

//go:generate go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate -f ../../../sqlc.yaml

//go:embed migrations/*.sql
var migrations embed.FS

// errNotMigrated is the readiness failure of an instance whose migrations are not applied yet.
var errNotMigrated = errors.New("the migrations are not applied yet")

// budget is the most connections that an instance opens to its database: the provisional budget of
// the shared cluster (ADR 0036), on a host of any size. River listens for its jobs on
// riverListenerConnections, one, which it takes out of the pool for good, so the pool holds that many
// fewer. The outbox's active relay keeps one of the pool's, and the requests and River's jobs share the
// rest.
const (
	budget                   = 10
	riverListenerConnections = 1
)

// poolSizeParameter is the parameter of a database address that sets the size of pgx's pool.
const poolSizeParameter = "pool_max_conns"

// Database is Identity's database.
type Database struct {
	pool     *pgxpool.Pool
	queries  *gen.Queries
	migrated atomic.Bool
}

// verified reports whether every attempt of parameters to connect verifies the server's certificate
// and name. pgconn gives each other sslmode, the default prefer among them, an attempt without TLS or
// with TLS that skips the verification.
func verified(parameters *pgconn.Config) bool {
	if parameters.TLSConfig == nil || parameters.TLSConfig.InsecureSkipVerify {
		return false
	}
	for _, fallback := range parameters.Fallbacks {
		if fallback.TLSConfig == nil || fallback.TLSConfig.InsecureSkipVerify {
			return false
		}
	}
	return true
}

// Open prepares the pool for the database at url, without connecting yet. The password is never part
// of url: each new connection reads it from passwordFile (ADR 0020), so that an instance whose
// database or password is missing still starts and reports that it is not ready. The pool's size is
// the instance's budget, so a url that sets it is refused, and so is a url whose connections do not
// all verify the server's certificate and name, which only sslmode=verify-full does (ADR 0039).
func Open(url, passwordFile string) (*Database, error) {
	// pgxpool takes the pool's size out of the parameters that pgconn parses, from any form of the
	// address, encoded or not, and from a service file alike, so they are read first as pgconn gives
	// them.
	parameters, err := pgconn.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("the database url: %w", err)
	}
	if parameters.Password != "" {
		return nil, errors.New("the database url holds a password: it comes from password_file")
	}
	if !verified(parameters) {
		return nil, errors.New("the database url does not set sslmode=verify-full: every connection verifies the server's certificate and name (ADR 0039)")
	}
	if _, set := parameters.RuntimeParams[poolSizeParameter]; set {
		return nil, fmt.Errorf("the database url sets %s: an instance opens %d connections at most (ADR 0036)", poolSizeParameter, budget)
	}
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("the database url: %w", err)
	}
	config.MaxConns = budget - riverListenerConnections
	config.BeforeConnect = func(_ context.Context, connection *pgx.ConnConfig) error {
		password, err := os.ReadFile(passwordFile)
		if err != nil {
			return fmt.Errorf("the database password: %w", err)
		}
		connection.Password = strings.TrimRight(string(password), "\r\n")
		return nil
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		return nil, err
	}
	return &Database{pool: pool, queries: gen.New(pool)}, nil
}

// Migrate applies the migrations that the database lacks: Identity's own, then those of the shared
// service library's outbox and of River (ADR 0034). Instances that start together take goose's
// advisory lock on the database and migrate one at a time. Each version of Identity only adds to its
// schema, and what a version stops using is removed by a later one, so the instances of the previous
// version keep working while the next one migrates (ADR 0032).
func (d *Database) Migrate(ctx context.Context) error {
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	db := stdlib.OpenDBFromPool(d.pool)
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, files, goose.WithSessionLocker(locker))
	if err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return err
	}
	if err := outbox.Migrate(ctx, d.pool); err != nil {
		return fmt.Errorf("the outbox's migrations: %w", err)
	}
	if err := jobqueue.Migrate(ctx, d.pool); err != nil {
		return fmt.Errorf("River's migrations: %w", err)
	}
	d.migrated.Store(true)
	return nil
}

// Pool is the database's connection pool, which the outbox's relay and River share with the stores.
func (d *Database) Pool() *pgxpool.Pool {
	return d.pool
}

// Check is the readiness signal of the database: the migrations are applied and principals can be
// read, as admission reads them.
func (d *Database) Check(ctx context.Context) error {
	if !d.migrated.Load() {
		return errNotMigrated
	}
	return d.queries.ReadPrincipals(ctx)
}

// Close closes the pool.
func (d *Database) Close() {
	d.pool.Close()
}
