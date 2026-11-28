package golib

// Greet returns a greeting; the fixture carries no external dependency so
// the module graph resolves offline.
func Greet(name string) string {
	return "hello " + name
}
