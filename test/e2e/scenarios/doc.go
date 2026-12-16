// Package scenarios drives the real compose stack (make e2e-up) through the scenarios E-01 to E-23 of
// docs/prompts/00-master-build-prompt.md. The scenarios are in *_test.go files behind the build tag "e2e";
// the files without the tag are helpers that need no Docker and are unit-tested by a plain "go test".
//
// Order. go test runs top-level tests file by file in file-name order, so the files are named to give a fixed
// order: e01..e23 files first (the stack stays up, no service is stopped), then z1 (E-15, profile ha), then
// z2..z4 (E-05, E-11, E-12, which stop services), then z9 (E-18, the secrets scan, last). Every test restores what it
// changed, also when it fails. No top-level test calls t.Parallel: a parallel top-level test is resumed only after all
// sequential ones, which would run it after the destructive scenarios. The scenarios share the few registered test
// certificates and one stack, so they are sequential; parallelism is only used inside a test.
package scenarios
