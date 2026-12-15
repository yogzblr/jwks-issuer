// Command piko-issuer is the Piko JWT issuer. Session 0 holds only a stub.
package main

import (
	"fmt"

	"github.com/yogzblr/jwks-issuer/issuer/internal/version"
)

func main() {
	fmt.Println("piko-issuer", version.Version, "(stub: implemented in sessions 1-4)")
}
