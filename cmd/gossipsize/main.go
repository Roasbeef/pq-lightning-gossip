// Command gossipsize prints the message size tables that
// docs/spec/pq-gossip.md quotes. Every message size is the length of a
// message that was built and serialized: the columns for this design by
// package pqgossip, and the PR 1371 column by lnd's lnwire package, which
// implements PR 1371's messages. No size in the tables is typed by hand.
//
// With no arguments it prints the tables. With -check and the path of the
// spec it fails if the copy between the spec's markers is not the current
// output.
//
// The inputs are of three kinds, and each constant in sizes.go says which:
// copied from a source, an assumption about something no source fixes yet,
// or an illustrative choice of message contents.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const (
	// beginMarker opens the generated region of the spec.
	beginMarker = "<!-- sizes:begin -->"

	// endMarker closes the generated region of the spec.
	endMarker = "<!-- sizes:end -->"
)

// check fails if the tables between the markers in the file at path are not
// the current report.
func check(path, current string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	_, rest, ok := strings.Cut(string(raw), beginMarker)
	if !ok {
		return fmt.Errorf("%s: size markers not found", path)
	}
	inner, _, ok := strings.Cut(rest, endMarker)
	if !ok {
		return fmt.Errorf("%s: size markers not found", path)
	}

	if strings.TrimSpace(inner) != strings.TrimSpace(current) {
		return fmt.Errorf("%s: size tables are stale; run make sizes "+
			"and paste the output between the markers", path)
	}

	return nil
}

func main() {
	checkPath := flag.String(
		"check", "", "fail if the size tables in this file are stale",
	)
	flag.Parse()

	current, err := report()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if *checkPath == "" {
		fmt.Println(current)
		return
	}

	if err := check(*checkPath, current); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println("sizes-check: ok")
}
