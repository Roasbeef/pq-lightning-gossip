# Gates for this repository. It holds documents only, so the gates check
# links, the wiki pages and index, and the computed size tables.

.PHONY: check doc-check sizes sizes-check

# The full gate. Run before calling any change done.
check: doc-check sizes-check

# Check links, wiki frontmatter and the index.
doc-check:
	@bash scripts/doc_check.sh

# Print the size tables that docs/spec/pq-gossip.md quotes.
sizes:
	@python3 scripts/sizes.py

# Fail if the tables pasted into the spec are not the script's output.
sizes-check:
	@python3 scripts/sizes.py --check docs/spec/pq-gossip.md
