//go:build e2e

package scenarios

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	composeDir string
	certDir    string
	dc         Compose
	results    Results
	secrets    Secrets

	restoreMu sync.Mutex
	restores  = map[int]func(){}
	restoreN  int

	// logArchive keeps the logs of containers the tests removed, for the secrets scan.
	logMu      sync.Mutex
	logArchive = map[string]string{}
)

func archive(name, logs string) {
	logMu.Lock()
	defer logMu.Unlock()
	logArchive[name] += logs
}

// restore registers an undo of a change to the stack. It runs as a test cleanup, and also when the run is about to hit
// the go test timeout or is interrupted (test cleanups do not run then). It runs at most once.
func restore(t *testing.T, fn func()) {
	restoreMu.Lock()
	restoreN++
	id := restoreN
	restores[id] = fn
	restoreMu.Unlock()
	t.Cleanup(func() { runRestore(id) })
}

func runRestore(id int) {
	restoreMu.Lock()
	fn := restores[id]
	delete(restores, id)
	restoreMu.Unlock()
	if fn != nil {
		fn()
	}
}

func runAllRestores() {
	for {
		restoreMu.Lock()
		max := 0
		for id := range restores {
			if id > max {
				max = id
			}
		}
		restoreMu.Unlock()
		if max == 0 {
			return
		}
		runRestore(max)
	}
}

func TestMain(m *testing.M) {
	flag.Parse()
	abs, err := filepath.Abs("../../../deploy/compose")
	if err != nil {
		panic(err)
	}
	composeDir, certDir = abs, filepath.Join(abs, ".generated", "certs")
	dc = Compose{Dir: composeDir, Profiles: []string{}}
	if err := stackUp(); err != nil {
		fmt.Fprintf(os.Stderr, "\nFAIL: the compose stack is not up (run `make e2e-up` first): %v\n\n", err)
		os.Exit(1)
	}
	loadStackSecrets()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		runAllRestores()
		os.Exit(1)
	}()
	if f := flag.Lookup("test.timeout"); f != nil {
		if d, _ := f.Value.(flag.Getter).Get().(time.Duration); d > 3*time.Minute {
			time.AfterFunc(d-2*time.Minute, func() {
				fmt.Fprintln(os.Stderr, "close to the go test timeout: restoring the stack")
				runAllRestores()
				writeResults()
				os.Exit(1)
			})
		}
	}
	code := m.Run()
	runAllRestores()
	writeResults()
	os.Exit(code)
}

func stackUp() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, opsURL+"/readyz", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("issuer ops port: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("issuer not ready: %d", resp.StatusCode)
	}
	for _, f := range []string{"agents.json", "piko-test-ca.pem", "piko-service-ca.pem"} {
		if _, err := os.Stat(filepath.Join(certDir, f)); err != nil {
			return err
		}
	}
	return nil
}

func writeResults() {
	md := results.Markdown()
	dir := filepath.Join("..", ".results")
	if err := os.MkdirAll(dir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "e2e-results.md"), []byte(md), 0o644)
	}
	fmt.Printf("\nE2E RESULTS (also in test/e2e/.results/e2e-results.md)\n%s\n", md)
}
