#!/usr/bin/env bash
# Checks that every relative markdown link in the repository resolves to a
# file. Copied from pq-sphinx, without its wiki index check, since this
# repository has no wiki.
set -u

cd "$(dirname "$0")/.."
status=0

while IFS= read -r file; do
	dir=$(dirname "$file")
	# Pull out link targets, drop anchors, skip URLs and bare anchors.
	while IFS= read -r target; do
		path=${target%%#*}
		[ -z "$path" ] && continue
		case "$path" in
		http://* | https://* | mailto:*) continue ;;
		esac
		if [ ! -e "$dir/$path" ]; then
			echo "broken link: $file -> $target"
			status=1
		fi
	done < <(grep -o '\]([^)]*)' "$file" | sed 's/^](//; s/)$//')
done < <(find . -name '*.md' -not -path './.git/*')

[ "$status" -eq 0 ] && echo "doc-check: ok"
exit "$status"
