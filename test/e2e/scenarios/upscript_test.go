package scenarios

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// K-9: on a first run up.sh kept "umask 077" after writing secrets.env, so the folder it mounts into the
// issuer (uid 65532) was readable by the host user only. The real up.sh runs here with docker and the
// prepare steps replaced by stubs, once with a normal umask and once with a strict one.
func TestUpScriptLeavesIssuerSecretsReadable(t *testing.T) {
	up, err := os.ReadFile("../../../deploy/compose/scripts/up.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, umask := range []string{"022", "077"} {
		t.Run("umask "+umask, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name string, content []byte) {
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, content, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write("scripts/up.sh", up)
			for _, s := range []string{"scripts/prepare-images.sh", "scripts/prepare-piko.sh", "scripts/prepare-issuer.sh", "scripts/render-edge.sh", "bin/docker"} {
				write(s, []byte("#!/bin/sh\nexit 0\n"))
			}
			cmd := exec.Command("sh", "-c", "umask "+umask+" && exec sh scripts/up.sh")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("up.sh: %v\n%s", err, out)
			}
			for name, want := range map[string]os.FileMode{
				".generated/issuer-secrets":             0o755,
				".generated/issuer-secrets/db_password": 0o644,
				".generated/secrets.env":                0o600,
			} {
				fi, err := os.Stat(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if got := fi.Mode().Perm(); got != want {
					t.Errorf("%s: mode %o, want %o", name, got, want)
				}
			}
		})
	}
}
