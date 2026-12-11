package main

import (
	"fmt"
	"net/http"
	"unsafe"

	"example.com/ms-go-fixture/nativedep"
)

// header reads the first four bytes of a buffer as one integer through an
// unsafe pointer conversion: the application's own unsafe boundary.
func header(buf []byte) uint32 {
	if len(buf) < 4 {
		return 0
	}
	return *(*uint32)(unsafe.Pointer(&buf[0]))
}

// status fetches a URL with the package-level client. golem reports this as
// an http-client signal, which is not an unsafe boundary.
func status(url string) int {
	response, err := http.Get(url)
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	return response.StatusCode
}

func main() {
	name := byte('x')
	fmt.Println(
		header([]byte{1, 0, 0, 0}),
		nativedep.Length("fixture"),
		nativedep.Consume(&nativedep.Record{Name: &name, Size: 1}),
		status("http://127.0.0.1:1/"),
	)
}
