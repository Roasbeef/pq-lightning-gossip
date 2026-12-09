# Gates for this repository. It holds documents, a Go package with the wire
# encodings of the messages the spec defines, and a Lean model of the same
# encodings. The gates check the Go code, the links, the wiki pages and index,
# and the size tables, which are measured from serialized messages.

.PHONY: check fmt-check vet test doc-check sizes sizes-check lean

# The full gate. Run before calling any change done.
check: fmt-check vet test doc-check sizes-check

# Fail if a Go file is not formatted.
fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

# Run go vet over every package.
vet:
	go vet ./...

# Run the tests, without the cache.
test:
	go test -count=1 ./...

# Check links, wiki frontmatter and the index.
doc-check:
	@bash scripts/doc_check.sh

# Print the size tables that docs/spec/pq-gossip.md quotes.
sizes:
	@go run ./cmd/gossipsize

# Fail if the tables pasted into the spec are not the tool's output.
sizes-check:
	@go run ./cmd/gossipsize -check docs/spec/pq-gossip.md

# Build the Lean model of the message encodings: its proofs, and its size
# tables checked against the numbers cmd/gossipsize prints. Then print the
# axioms the headline theorems rest on. Needs elan; not part of check.
lean:
	cd docs/formal/lean && lake build && lake env lean Axioms.lean
