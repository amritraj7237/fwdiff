// Package store saves releases and their differences in SQLite or PostgreSQL.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib" // driver "pgx"
	_ "modernc.org/sqlite"             // driver "sqlite", needs no C compiler

	"github.com/amritraj7237/fwdiff/internal/diff"
	"github.com/amritraj7237/fwdiff/internal/identity"
	"github.com/amritraj7237/fwdiff/internal/sbom"
)

//go:embed schema.sql
var schema string

// Store is an open database with the schema applied.
type Store struct{ db *sql.DB }

// Open takes a postgres:// URL or the path of a SQLite file.
func Open(target string) (*Store, error) {
	driver, dsn := "sqlite", target+"?_pragma=foreign_keys(1)"
	if strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://") {
		driver, dsn = "pgx", target
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return &Store{db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Save stores both releases and their differences in one transaction. Saving
// the same pair again replaces its rows.
func (s *Store) Save(ctx context.Context, old, new *sbom.SBOM, r diff.Result) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit

	for _, b := range []*sbom.SBOM{old, new} {
		if err := saveRelease(ctx, tx, b); err != nil {
			return fmt.Errorf("save %s: %w", b.Label, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM component_change WHERE old_sha256 = $1 AND new_sha256 = $2`, old.SHA256, new.SHA256); err != nil {
		return err
	}
	for i, c := range r.Changes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO component_change (old_sha256, new_sha256, position, name, kind, old_version, new_version)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			old.SHA256, new.SHA256, i, c.Name, string(c.Kind), c.Old, c.New); err != nil {
			return fmt.Errorf("save change of %s: %w", c.Name, err)
		}
	}
	return tx.Commit()
}

func saveRelease(ctx context.Context, tx *sql.Tx, b *sbom.SBOM) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO release (sha256, label, built_at) VALUES ($1, $2, $3) ON CONFLICT (sha256) DO NOTHING`,
		b.SHA256, b.Label, b.Timestamp); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM component WHERE release_sha256 = $1`, b.SHA256); err != nil {
		return err
	}
	for i, c := range b.Components {
		status, reason := identity.Check(c)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO component (release_sha256, position, name, version, type, purl, cpe, status, reason)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			b.SHA256, i, c.Name, c.Version, c.Type, c.PURL, c.CPE, string(status), reason); err != nil {
			return fmt.Errorf("component %s: %w", c.Name, err)
		}
	}
	return nil
}

// ChangedNotMatchable lists components that changed between two saved releases
// and cannot be looked up in the new one.
func (s *Store) ChangedNotMatchable(ctx context.Context, oldSHA256, newSHA256 string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ch.name
		FROM component_change ch
		WHERE ch.old_sha256 = $1 AND ch.new_sha256 = $2
		  AND EXISTS (
		      SELECT 1 FROM component c
		      WHERE c.release_sha256 = ch.new_sha256 AND c.name = ch.name
		        AND c.version = ch.new_version AND c.status <> 'matchable')
		ORDER BY ch.position`, oldSHA256, newSHA256)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
