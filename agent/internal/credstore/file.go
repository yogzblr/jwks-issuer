package credstore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

// File is the Docker and VM store: the credential is one file, mode 0600, written atomically;
// the UUID is a second file next to it, created exclusively so replicas on a shared volume
// converge on one UUID.
type File struct{ path string }

// NewFile returns a file store whose credential is at path (the UUID is at path + ".uuid").
func NewFile(path string) *File { return &File{path: path} }

func (f *File) uuidPath() string { return f.path + ".uuid" }

func (f *File) Shared() bool          { return true }
func (f *File) CacheCredential() bool { return false }
func (f *File) Name() string          { return "file" }

func readTrimmed(p string) (string, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: read %s: %v", ErrUnusable, filepath.Base(p), cause(err))
	}
	return strings.TrimSpace(string(b)), nil
}

func (f *File) Load(context.Context) (Record, error) {
	cred, err := readTrimmed(f.path)
	if err != nil {
		return Record{}, err
	}
	u, err := readTrimmed(f.uuidPath())
	if err != nil {
		return Record{}, err
	}
	return Record{AgentUUID: u, Credential: redact.Secret(cred)}, nil
}

// writeTemp writes data to a new temp file in dir (mode 0600) and fsyncs it.
func writeTemp(dir string, data []byte) (string, error) {
	t, err := os.CreateTemp(dir, ".piko-tmp-*")
	if err != nil {
		return "", err
	}
	name := t.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(name)
		}
	}()
	if err := t.Chmod(0o600); err != nil {
		t.Close()
		return "", err
	}
	if _, err := t.Write(data); err != nil {
		t.Close()
		return "", err
	}
	if err := t.Sync(); err != nil {
		t.Close()
		return "", err
	}
	if err := t.Close(); err != nil {
		return "", err
	}
	ok = true
	return name, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func (f *File) SaveUUID(ctx context.Context, uuid string) (string, error) {
	dir := filepath.Dir(f.path)
	tmp, err := writeTemp(dir, []byte(uuid+"\n"))
	if err != nil {
		return "", fmt.Errorf("save uuid: %w", cause(err))
	}
	defer os.Remove(tmp)
	// link fails when the target exists: the first writer wins, the others adopt its UUID.
	if err := os.Link(tmp, f.uuidPath()); err != nil {
		if errors.Is(err, fs.ErrExist) {
			existing, rerr := readTrimmed(f.uuidPath())
			if rerr != nil {
				return "", rerr
			}
			if existing != "" {
				return existing, nil
			}
		}
		return "", fmt.Errorf("save uuid: %w", cause(err))
	}
	syncDir(dir)
	return uuid, nil
}

func (f *File) SaveCredential(ctx context.Context, cred redact.Secret) (redact.Secret, bool, error) {
	dir := filepath.Dir(f.path)
	tmp, err := writeTemp(dir, []byte(cred.Reveal()+"\n"))
	if err != nil {
		return "", false, fmt.Errorf("save credential: %w", cause(err))
	}
	if err := os.Rename(tmp, f.path); err != nil {
		os.Remove(tmp)
		return "", false, fmt.Errorf("save credential: %w", cause(err))
	}
	syncDir(dir)
	return cred, true, nil
}

// Probe creates and removes a temporary file in the credential directory.
func (f *File) Probe(context.Context) error {
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("credential directory %s is not writable: %w", dir, cause(err))
	}
	name, err := writeTemp(dir, []byte("probe"))
	if err != nil {
		return fmt.Errorf("credential directory %s is not writable: %w", dir, cause(err))
	}
	return os.Remove(name)
}

// cause strips the file path from an *os.PathError so messages carry only the reason.
func cause(err error) error {
	if u := errors.Unwrap(err); u != nil {
		return u
	}
	return err
}

// Path returns the credential file path (tests and diagnostics).
func (f *File) Path() string { return f.path }
