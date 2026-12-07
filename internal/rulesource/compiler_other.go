//go:build !linux || (!amd64 && !arm64)

package rulesource

import "fmt"

func restrictSourceCompiler() error {
	return fmt.Errorf("source compiler isolation requires Linux amd64/arm64")
}
