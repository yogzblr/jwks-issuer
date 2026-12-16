package scenarios

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Compose runs docker compose the way deploy/compose/scripts/up.sh does (same files, project "piko-e2e").
type Compose struct {
	Dir      string // deploy/compose
	Profiles []string
}

// Project is the compose project name (the "name:" of docker-compose.yml); Network is its network.
const (
	Project = "piko-e2e"
	Network = Project + "_piko-net"
)

// Args returns the docker arguments for a compose command.
func (c Compose) Args(cmd ...string) []string {
	a := []string{"compose", "--env-file", ".env.example", "--env-file", ".generated/secrets.env"}
	for _, p := range c.Profiles {
		a = append(a, "--profile", p)
	}
	return append(a, cmd...)
}

// Run executes a compose command and returns its standard output.
func (c Compose) Run(cmd ...string) (string, error) { return docker(c.Dir, c.Args(cmd...)...) }

// Docker executes a docker command and returns its standard output. An error carries the exit status and
// the end of standard error, never the arguments (they can hold secrets).
func Docker(args ...string) (string, error) { return docker("", args...) }

func docker(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		e := strings.TrimSpace(errb.String())
		if len(e) > 600 {
			e = e[len(e)-600:]
		}
		verb := args[0]
		if len(args) > 1 {
			verb += " " + args[1]
		}
		return out.String(), fmt.Errorf("docker %s: %v: %s", verb, err, e)
	}
	return out.String(), nil
}

// Logs returns stdout and stderr of a container.
func Logs(container string) (string, error) {
	cmd := exec.Command("docker", "logs", container)
	b, err := cmd.CombinedOutput()
	return string(b), err
}
