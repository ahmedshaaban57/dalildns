// Command goresolve resolves one name with Go's built-in (pure Go) resolver
// and prints the result in the same format as lab/cname/gai.c. Used by the
// CNAME-order lab as a third client implementation next to glibc and musl.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: goresolve NAME")
		os.Exit(64)
	}
	r := &net.Resolver{PreferGo: true}
	ips, err := r.LookupIP(context.Background(), "ip4", os.Args[1])
	if err != nil {
		fmt.Printf("getaddrinfo %s: error (%v)\n", os.Args[1], err)
		os.Exit(2)
	}
	for _, ip := range ips {
		fmt.Printf("getaddrinfo %s: %s\n", os.Args[1], ip)
	}
	fmt.Printf("getaddrinfo %s: %d address(es)\n", os.Args[1], len(ips))
}
