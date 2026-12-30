// Command fwdiff compares the CycloneDX SBOMs of two firmware releases and
// flags every component that cannot be looked up in a vulnerability database.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/amritraj7237/fwdiff/internal/diff"
	"github.com/amritraj7237/fwdiff/internal/report"
	"github.com/amritraj7237/fwdiff/internal/sbom"
	"github.com/amritraj7237/fwdiff/internal/store"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run returns 0 on success, 1 when the comparison failed and 2 for wrong usage.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("fwdiff", flag.ContinueOnError)
	flags.SetOutput(stderr)
	asJSON := flags.Bool("json", false, "print JSON instead of a table")
	full := flags.Bool("full", false, "print one row per component instead of grouping equal changes")
	db := flags.String("db", "", "also save to this SQLite file or postgres:// URL")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: fwdiff [flags] OLD.cdx.json NEW.cdx.json")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if flags.NArg() != 2 {
		flags.Usage()
		return 2
	}
	if err := compare(flags.Arg(0), flags.Arg(1), *db, *asJSON, *full, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, "fwdiff:", err)
		return 1
	}
	return 0
}

func compare(oldPath, newPath, db string, asJSON, full bool, stdout, stderr io.Writer) error {
	old, err := sbom.Load(oldPath)
	if err != nil {
		return err
	}
	new, err := sbom.Load(newPath)
	if err != nil {
		return err
	}
	result := diff.Compare(old, new)

	saved := ""
	if db != "" {
		if saved, err = save(db, old, new, result); err != nil {
			return fmt.Errorf("database: %w", err)
		}
	}
	if asJSON {
		fmt.Fprint(stderr, saved) // keep stdout valid JSON
		return report.JSON(stdout, old, new, result)
	}
	if err := report.Table(stdout, old, new, result, full); err != nil {
		return err
	}
	fmt.Fprint(stdout, saved)
	return nil
}

func save(target string, old, new *sbom.SBOM, result diff.Result) (string, error) {
	s, err := store.Open(target)
	if err != nil {
		return "", err
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.Save(ctx, old, new, result); err != nil {
		return "", err
	}
	names, err := s.ChangedNotMatchable(ctx, old.SHA256, new.SHA256)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Saved. The database says %d of the %d changed components cannot be looked up.\n", len(names), len(result.Changes)), nil
}
