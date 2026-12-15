package migrations_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/jwks-issuer/issuer/internal/migrations"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

// F-03: destructive statements are rejected unless the file carries the contract marker.
func TestF03LintRejectsDestructiveStatements(t *testing.T) {
	bad := []string{
		"ALTER TABLE agents DROP COLUMN x;",
		"drop table audit;",
		"ALTER TABLE agents RENAME COLUMN a TO b;",
		"ALTER TABLE agents RENAME TO agents2;",
		"ALTER TABLE agents ALTER COLUMN a TYPE bigint;",
		"ALTER TABLE agents ALTER COLUMN a SET DATA TYPE bigint;",
		"ALTER TABLE agents DROP CONSTRAINT c;",
		"DROP INDEX i;",
		"TRUNCATE audit;",
		"ALTER TABLE agents ALTER COLUMN a SET NOT NULL;",
		"DELETE FROM audit;",
	}
	for _, s := range bad {
		if len(migrations.Lint(s)) == 0 {
			t.Errorf("accepted: %s", s)
		}
		if got := migrations.Lint("-- contract\n" + s); len(got) != 0 {
			t.Errorf("marker did not allow: %s (%v)", s, got)
		}
	}
	good := []string{
		"CREATE TABLE t (a int);",
		"ALTER TABLE agents ADD COLUMN agent_kind text NOT NULL DEFAULT 'single';",
		"ALTER TABLE agents ALTER COLUMN a DROP NOT NULL;",
		"CREATE INDEX i ON t (a);",
		"INSERT INTO t VALUES (1);",
		"-- DROP TABLE x is only a comment\nSELECT 1;",
		"DELETE FROM t WHERE a = 1;",
	}
	for _, s := range good {
		if got := migrations.Lint(s); len(got) != 0 {
			t.Errorf("rejected %q: %v", s, got)
		}
	}
}

func TestLintDir(t *testing.T) {
	dir := t.TempDir()
	w := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w("V1__ok.sql", "CREATE TABLE a (x int);")
	w("V2__bad.sql", "DROP TABLE a;")
	w("V2__dup.sql", "SELECT 1;")
	w("bad_name.sql", "SELECT 1;")
	problems, highest, err := migrations.LintDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if highest != 2 {
		t.Fatalf("highest %d", highest)
	}
	all := strings.Join(problems, "\n")
	for _, want := range []string{"V2__bad.sql: DROP", "duplicate version 2", "bad_name.sql: name must be"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing problem %q in:\n%s", want, all)
		}
	}
}

// The shipped migrations pass the lint, and the schema window compiled into the binary matches them.
func TestShippedMigrationsLintAndMatchSchemaWindow(t *testing.T) {
	problems, highest, err := migrations.LintDir("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("shipped migrations fail the lint:\n%s", strings.Join(problems, "\n"))
	}
	if highest != store.MaxSchema {
		t.Fatalf("latest migration is V%d but store.MaxSchema is %d: bump the window in the same change", highest, store.MaxSchema)
	}
	if store.MinSchema > store.MaxSchema {
		t.Fatal("window inverted")
	}
}
