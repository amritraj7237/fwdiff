package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amritraj7237/fwdiff/internal/diff"
	"github.com/amritraj7237/fwdiff/internal/sbom"
)

// eachDatabase runs a test on SQLite, and on PostgreSQL too when
// FWDIFF_TEST_POSTGRES holds a connection URL. Each run gets an empty schema.
func eachDatabase(t *testing.T, test func(t *testing.T, s *Store)) {
	t.Run("sqlite", func(t *testing.T) {
		test(t, open(t, filepath.Join(t.TempDir(), "fw.db")))
	})
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("FWDIFF_TEST_POSTGRES")
		if url == "" {
			t.Skip("FWDIFF_TEST_POSTGRES is not set")
		}
		admin, err := sql.Open("pgx", url)
		if err != nil {
			t.Fatal(err)
		}
		schema := fmt.Sprintf("fwdiff_test_%d", time.Now().UnixNano())
		if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
				t.Error(err)
			}
			admin.Close()
		})
		test(t, open(t, url+"?search_path="+schema))
	})
}

func open(t *testing.T, dsn string) *Store {
	t.Helper()
	s, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func realReleases(t *testing.T) (old, new *sbom.SBOM) {
	t.Helper()
	var err error
	if old, err = sbom.Load("../../testdata/openwrt-24.10.0-ath79-generic.bom.cdx.json"); err != nil {
		t.Fatal(err)
	}
	if new, err = sbom.Load("../../testdata/openwrt-24.10.4-ath79-generic.bom.cdx.json"); err != nil {
		t.Fatal(err)
	}
	return old, new
}

func count(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSaveTwiceStoresEachReleaseOnce(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *Store) {
		old, new := realReleases(t)
		for i := 0; i < 2; i++ {
			if err := s.Save(context.Background(), old, new, diff.Compare(old, new)); err != nil {
				t.Fatal(err)
			}
		}
		for table, want := range map[string]int{"release": 2, "component": 280, "component_change": 90} {
			if got := count(t, s, table); got != want {
				t.Errorf("%s has %d rows, want %d", table, got, want)
			}
		}
	})
}

func TestChangedNotMatchableAgreesWithTheDiff(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *Store) {
		old, new := realReleases(t)
		result := diff.Compare(old, new)
		if err := s.Save(context.Background(), old, new, result); err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, c := range result.Changes {
			if c.Reason != "" {
				want = append(want, c.Name)
			}
		}
		got, err := s.ChangedNotMatchable(context.Background(), old.SHA256, new.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if len(want) == 0 || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("SQL query found %d: %v\nGo diff found %d: %v", len(got), got, len(want), want)
		}
	})
}

func TestSaveIsAllOrNothing(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *Store) {
		old, new := realReleases(t)
		bad := diff.Result{Changes: []diff.Change{{Name: "x", Kind: "not-a-kind", Identity: "matchable"}}}
		if err := s.Save(context.Background(), old, new, bad); err == nil {
			t.Fatal("an invalid change kind was accepted")
		}
		if got := count(t, s, "release"); got != 0 {
			t.Errorf("release has %d rows after a failed save, want 0", got)
		}
	})
}
