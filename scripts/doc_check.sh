#!/usr/bin/env bash
# Checks the documents. Every relative markdown link must resolve to a file.
# Every page under docs/wiki/ must start with frontmatter that has a title, a
# known type, an updated date and a sources list whose paths exist. Every file
# under docs/wiki/ and docs/raw/ must be linked from docs/index.md, and every
# wiki page must have an inbound link from another page.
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

# Wiki frontmatter.
while IFS= read -r page; do
	if [ "$(sed -n 1p "$page")" != "---" ]; then
		echo "no frontmatter: $page"
		status=1
		continue
	fi
	front=$(awk 'NR == 1 { next } /^---$/ { exit } { print }' "$page")
	for key in title type updated sources; do
		if ! printf '%s\n' "$front" | grep -q "^$key:"; then
			echo "frontmatter lacks $key: $page"
			status=1
		fi
	done
	type=$(printf '%s\n' "$front" | sed -n 's/^type: *//p')
	case "$type" in
	overview | concept | implementation | source | questions) ;;
	*)
		echo "unknown page type '$type': $page"
		status=1
		;;
	esac
	srcs=$(printf '%s\n' "$front" | sed -n 's/^sources: *\[\(.*\)\]$/\1/p')
	for src in $(printf '%s' "$srcs" | tr ',' ' '); do
		if [ ! -e "$src" ]; then
			echo "frontmatter source missing: $page -> $src"
			status=1
		fi
	done
done < <(find docs/wiki -name '*.md' | sort)

# Index coverage and inbound links.
while IFS= read -r file; do
	rel=${file#docs/}
	if ! grep -q "]($rel)" docs/index.md; then
		echo "not in docs/index.md: $file"
		status=1
	fi
done < <(find docs/wiki docs/raw -name '*.md' | sort)

while IFS= read -r page; do
	name=$(basename "$page")
	inbound=$(grep -rl --include='*.md' "]([^)]*$name\(#[^)]*\)\?)" . 2>/dev/null |
		grep -v "^\./$page$" | grep -v '^\./docs/index.md$' | head -1)
	if [ -z "$inbound" ]; then
		echo "no inbound link besides the index: $page"
		status=1
	fi
done < <(find docs/wiki -name '*.md' | sort)

[ "$status" -eq 0 ] && echo "doc-check: ok"
exit "$status"
