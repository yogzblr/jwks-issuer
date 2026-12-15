// Command piko-tunnel is the Piko tunnel agent. Session 0 holds only a stub.
package main

import (
	"fmt"

	"github.com/yogzblr/jwks-issuer/agent/internal/version"
)

func main() {
	fmt.Println("piko-tunnel", version.Version, "(stub: implemented in sessions 5-6)")
}
