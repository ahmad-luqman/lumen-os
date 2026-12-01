// M10 census (#580): build and run with the stock Alpine Go toolchain.
package main

import (
	"example.com/census"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"
)

func main() {
	if census.Answer() != 42 {
		panic("local proxy module mismatch")
	}
	var wg sync.WaitGroup
	results := make(chan int, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = byte(j)
			}
			results <- int(b[len(b)-1])
		}()
	}
	wg.Wait()
	close(results)
	total := 0
	for n := range results {
		total += n
	}
	if total != 32*255 {
		panic(total)
	}
	runtime.GC()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "census-go")
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Get("http://" + listener.Addr().String())
	if err != nil {
		panic(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || string(body) != "census-go" {
		panic("HTTP mismatch")
	}
	if err := server.Close(); err != nil {
		panic(err)
	}
	if err := <-done; err != http.ErrServerClosed {
		panic(err)
	}
}
