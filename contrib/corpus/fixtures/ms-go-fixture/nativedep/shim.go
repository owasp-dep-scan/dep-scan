// Package nativedep crosses into C through cgo: the dependency's unsafe
// boundary.
package nativedep

/*
#include <stdlib.h>
#include <string.h>

static size_t consume(void *record) { return record != NULL; }
*/
import "C"

import "unsafe"

// Record holds a Go pointer, so cgo's check of a pointer to it has to scan
// the whole object.
type Record struct {
	Name *byte
	Size int
}

// Length copies the string into C memory and measures it there.
func Length(text string) int {
	cs := C.CString(text)
	defer C.free(unsafe.Pointer(cs))
	return int(C.strlen(cs))
}

// Consume passes a Go record to C as an untyped pointer.
func Consume(record *Record) int {
	return int(C.consume(unsafe.Pointer(record)))
}
