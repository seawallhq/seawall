#!/usr/bin/env bash
# Tests scripts/check_docs.py on sample Markdown in a temporary repository.
set -uo pipefail
root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-docs-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Clear git variables, so the temporary repository never touches the real one.
while IFS= read -r var; do unset "$var"; done < <(env | sed -n 's/^\(GIT_[A-Z_]*\)=.*/\1/p')

git init -q "$tmp"
cd "$tmp" || exit 1
printf 'Good text. See [the guide](guide.md).\n' >good.md
printf 'Guide.\n' >guide.md
printf 'It%ss broken. Read [this](missing.md).\n' "'" >bad.md

out="$(python3 "$root/scripts/check_docs.py" good.md guide.md)" || { echo "FAIL check_docs: clean files reported problems: $out"; exit 1; }
out="$(python3 "$root/scripts/check_docs.py" bad.md)" && { echo "FAIL check_docs: bad.md passed"; exit 1; }
grep -q 'contraction' <<<"$out" || { echo "FAIL check_docs: no contraction finding"; exit 1; }
grep -q 'broken link' <<<"$out" || { echo "FAIL check_docs: no broken-link finding"; exit 1; }

fence='```'
tick='`'

# One sentence per line, in the listed files only.
mkdir -p docs
{
  printf 'One sentence.\nThe next one (with a note).\n\n'
  printf '*   **Label.** One sentence.\n    The next one.\n1.  One sentence.\n\n'
  printf '| A. B | C |\n| --- | --- |\n| One. Two. | Three. |\n\n## 1. A heading\n\n'
  printf '%stext\nOne. Two.\n%s\n\n' "$fence" "$fence"
  printf 'Read %sa. b%s and [the. guide](../guide.md) now.\n' '`' '`'
  printf 'See "5. Name" in the design.\nSee "12. Name" in the design.\n'
} >docs/agents.md
out="$(python3 "$root/scripts/check_docs.py" docs/agents.md)" || { echo "FAIL check_docs: one sentence per line reported problems: $out"; exit 1; }
two_sentences=('One. Two.' '*   One. Two.' '*   **Label.** One. Two.' '    One. Two.' '(One.) Two.' '**One.** Two. Three.' 'One **two.** Three.' 'Is it? Yes.' 'It has 12. Two.' 'Read %sa%s. Two.' 'One. %sa%s is two.' 'One. [The guide](../guide.md) is two.')
for text in "${two_sentences[@]}"; do
  printf 'Text.\n\n%s\n' "${text//%s/$tick}" >docs/agents.md
  out="$(python3 "$root/scripts/check_docs.py" docs/agents.md)" && { echo "FAIL check_docs: two sentences on a line passed: $text"; exit 1; }
  grep -qx "docs/agents.md:3: more than one sentence on a line" <<<"$out" || { echo "FAIL check_docs: no sentence finding for $text: $out"; exit 1; }
done
printf 'One. Two.\n' >docs/other.md
out="$(python3 "$root/scripts/check_docs.py" docs/other.md)" || { echo "FAIL check_docs: the sentence rule ran on another file: $out"; exit 1; }
rm -r docs

# Local absolute paths. The test builds each path at run time, so this file holds none.
for dir in Users home private tmp; do
  p="/$dir/someone/notes.txt"
  printf 'Read %s now.\n' "$p" >path-prose.md
  printf 'Read %s%s%s now.\n' '`' "$p" '`' >path-code.md
  printf '%stext\n%s\n%s\n' "$fence" "$p" "$fence" >path-fence.md
  printf 'Text.\n\n### 🔍 Assumption Lifecycle Legend:\n\n%s\n' "$p" >path-legend.md
  for f in path-prose.md path-code.md path-fence.md path-legend.md; do
    out="$(python3 "$root/scripts/check_docs.py" "$f")" && { echo "FAIL check_docs: $f with /$dir/ passed"; exit 1; }
    grep -q "^$f:[0-9]*: local path: '/$dir/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding in $f for /$dir/: $out"; exit 1; }
  done
  printf '%stext example\n%s\n%s\nText.\n' "$fence" "$p" "$fence" >path-example.md
  out="$(python3 "$root/scripts/check_docs.py" path-example.md)" || { echo "FAIL check_docs: example fence with /$dir/ reported problems: $out"; exit 1; }
done
printf '%stext example\n%s\nRead /%s/someone/notes.txt now.\n' "$fence" "$fence" Users >path-after-example.md
out="$(python3 "$root/scripts/check_docs.py" path-after-example.md)" && { echo "FAIL check_docs: path after an example fence passed"; exit 1; }
printf 'Text.\n%stext example\nRead /%s/someone/notes.txt now.\n' "$fence" Users >path-unclosed.md
out="$(python3 "$root/scripts/check_docs.py" path-unclosed.md)" && { echo "FAIL check_docs: unclosed example fence passed"; exit 1; }
grep -q "^path-unclosed.md:2: local path: unclosed example fence" <<<"$out" || { echo "FAIL check_docs: no unclosed-fence finding: $out"; exit 1; }

# More local path forms: WSL, the root user, the macOS TMPDIR and a Windows home folder.
printf 'See /%s/%s/%s/bob/x.\n' mnt c Users >path-wsl.md
printf 'See /%s/.ssh/x.\n' root >path-root.md
printf 'See /%s/%s/ab/T/x.\n' var folders >path-varfolders.md
printf 'See %s:\\%s\\bob\\x.\n' C Users >path-windows.md
for f in path-wsl.md path-root.md path-varfolders.md path-windows.md; do
  out="$(python3 "$root/scripts/check_docs.py" "$f")" && { echo "FAIL check_docs: $f passed"; exit 1; }
  grep -q "^$f:1: local path" <<<"$out" || { echo "FAIL check_docs: no local-path finding in $f: $out"; exit 1; }
done

# CommonMark fences. An inline code span that starts a line opens no block.
printf '%s example %s marks a block.\nRead /%s/someone/x now.\n%ssh\nls\n%s\n' "$fence" "$fence" Users "$fence" "$fence" >fence-inline.md
out="$(python3 "$root/scripts/check_docs.py" fence-inline.md)" && { echo "FAIL check_docs: path after an inline-code fake fence passed"; exit 1; }
grep -q "^fence-inline.md:2: local path" <<<"$out" || { echo "FAIL check_docs: no local-path finding after a fake fence: $out"; exit 1; }
# An example fence line inside a plain block neither closes it nor opens a new block.
printf '%stext\n%stext example\n%s\nIt%ss wrong.\n' "$fence" "$fence" "$fence" "'" >fence-nested-plain.md
out="$(python3 "$root/scripts/check_docs.py" fence-nested-plain.md)" && { echo "FAIL check_docs: wording after a nested example line passed"; exit 1; }
grep -q "^fence-nested-plain.md:4: contraction" <<<"$out" || { echo "FAIL check_docs: no contraction finding after the plain block: $out"; exit 1; }
# Inner fences inside a four-backtick example block do not end the exemption.
printf '%s%stext example\n%ssh\nls /%s/someone\n%s\nRead /%s/someone/x.\n~~~\n%s%s\nText.\n' "$fence" '`' "$fence" Users "$fence" home "$fence" '`' >fence-four.md
out="$(python3 "$root/scripts/check_docs.py" fence-four.md)" || { echo "FAIL check_docs: nested fences in an example block reported problems: $out"; exit 1; }
# Only the exact word example marks a block.
printf '%stext not-example\nRead /%s/someone/x.\n%s\n' "$fence" Users "$fence" >fence-not-example.md
out="$(python3 "$root/scripts/check_docs.py" fence-not-example.md)" && { echo "FAIL check_docs: a not-example block passed"; exit 1; }
grep -q "^fence-not-example.md:2: local path" <<<"$out" || { echo "FAIL check_docs: no local-path finding in a not-example block: $out"; exit 1; }
# A fence line with four spaces of indentation outside a list starts an indented code block.
printf 'Text.\n\n    %stext example\n    Read /%s/someone/x.\n' "$fence" Users >fence-indented.md
out="$(python3 "$root/scripts/check_docs.py" fence-indented.md)" && { echo "FAIL check_docs: a path in an indented code block passed"; exit 1; }
grep -q "^fence-indented.md:4: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding in an indented code block: $out"; exit 1; }
grep -q 'unclosed example fence' <<<"$out" && { echo "FAIL check_docs: an indented code block opened an example fence: $out"; exit 1; }
# Inside a list item, the same line is a fence, also in a nested item and after a blank line.
printf '*   Item.\n\n    %stext example\n    Read /%s/someone/x.\n    %s\n\n    1.  Nested.\n\n        %stext example\n        Read /%s/someone/x.\n        %s\n' "$fence" Users "$fence" "$fence" home "$fence" >fence-list.md
out="$(python3 "$root/scripts/check_docs.py" fence-list.md)" || { echo "FAIL check_docs: example fences in list items reported problems: $out"; exit 1; }
# After the list ends, the line is in an indented code block again.
printf '*   Item.\n\nText.\n\n    %stext example\n    Read /%s/someone/x.\n' "$fence" Users >fence-after-list.md
out="$(python3 "$root/scripts/check_docs.py" fence-after-list.md)" && { echo "FAIL check_docs: a path in an indented code block after a list passed"; exit 1; }
grep -q "^fence-after-list.md:6: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding after a list: $out"; exit 1; }
# A thematic break and a list marker in an indented code block open no list item.
printf '* * *\n\n    %stext example\n    Read /%s/someone/x.\n' "$fence" Users >fence-break.md
printf 'Text.\n\n    - item\n      %stext example\n      Read /%s/someone/x.\n' "$fence" Users >fence-code-marker.md
for f in fence-break.md fence-code-marker.md; do
  out="$(python3 "$root/scripts/check_docs.py" "$f")" && { echo "FAIL check_docs: a path in an indented code block of $f passed"; exit 1; }
  grep -q "^$f:[45]: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding in $f: $out"; exit 1; }
done
# Bold or emphasis at the start of a paragraph opens no list item.
printf '**Bold** text.\n\n     %stext example\n     Read /%s/someone/x.\n' "$fence" Users >fence-bold.md
out="$(python3 "$root/scripts/check_docs.py" fence-bold.md)" && { echo "FAIL check_docs: a path in an indented code block after bold text passed"; exit 1; }
grep -q "^fence-bold.md:4: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding after bold text: $out"; exit 1; }
# Inline code at the start of a line continues the list item paragraph, so the example fence after it holds.
printf '*   Item text\n%sa%s more text\n\n    %stext example\n    Read /%s/someone/x.\n    %s\n' "$fence" "$fence" "$fence" Users "$fence" >fence-inline-item.md
out="$(python3 "$root/scripts/check_docs.py" fence-inline-item.md)" || { echo "FAIL check_docs: inline code in a list item closed it: $out"; exit 1; }
# A heading or a thematic break ends a list, a code block ends a paragraph, and a thematic break in an
# item opens no nested item. In each file, the fence after it starts an indented code block.
printf '*   Item\n# Heading\n\n    %stext example\n    Read /%s/someone/x.\n    %s\n' "$fence" Users "$fence" >list-heading.md
printf '*   Item\n***\n\n    %stext example\n    Read /%s/someone/x.\n    %s\n' "$fence" Users "$fence" >list-break.md
printf '*   Item\n\n    %stext\n    code\n    %s\nText.\n\n    %stext example\n    Read /%s/someone/x.\n    %s\n' "$fence" "$fence" "$fence" Users "$fence" >list-after-block.md
printf '*   Item\n\n    * * *\n\n        %stext example\n        Read /%s/someone/x.\n        %s\n' "$fence" Users "$fence" >list-nested-break.md
for f in list-heading.md list-break.md list-after-block.md list-nested-break.md; do
  out="$(python3 "$root/scripts/check_docs.py" "$f")" && { echo "FAIL check_docs: a path in an indented code block of $f passed"; exit 1; }
  grep -q "^$f:[0-9]*: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding in $f: $out"; exit 1; }
done
# The content of an empty list item starts one column after the marker, so five spaces still make a fence.
printf -- '-\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$fence" Users "$fence" >fence-empty-item.md
out="$(python3 "$root/scripts/check_docs.py" fence-empty-item.md)" || { echo "FAIL check_docs: an example fence under an empty list item reported problems: $out"; exit 1; }

# A block that opens in a list item ends with the item (CommonMark). The line after it gets every rule.
printf '*   Item\n\n    %stext example\n    x\nRead /%s/someone/x.\n' "$fence" Users >item-end-example.md
out="$(python3 "$root/scripts/check_docs.py" item-end-example.md)" && { echo "FAIL check_docs: a path after a list item with an example block passed"; exit 1; }
grep -q "^item-end-example.md:5: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding after the item end: $out"; exit 1; }
grep -q 'unclosed' <<<"$out" && { echo "FAIL check_docs: a block ended by its list item counted as unclosed: $out"; exit 1; }
printf '*   Item\n\n    %stext\n    x\nIt%ss wrong.\n' "$fence" "'" >item-end-plain.md
out="$(python3 "$root/scripts/check_docs.py" item-end-plain.md)" && { echo "FAIL check_docs: wording after a list item with a plain block passed"; exit 1; }
grep -q "^item-end-plain.md:5: contraction" <<<"$out" || { echo "FAIL check_docs: no contraction finding after the item end: $out"; exit 1; }
# The line after the item end is no paragraph text, so it ends the list.
printf '*   Item

    %stext
    x
Text.

     %stext example
     Read /%s/someone/x.
     %s
' "$fence" "$fence" Users "$fence" >item-end-list.md
out="$(python3 "$root/scripts/check_docs.py" item-end-list.md)" && { echo "FAIL check_docs: a path after the list end passed"; exit 1; }
grep -q "^item-end-list.md:8: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding after the list end: $out"; exit 1; }
# A blank line inside the block keeps it open.
printf '*   Item\n\n    %stext example\n\n    Read /%s/someone/x.\n    %s\n' "$fence" Users "$fence" >item-block-blank.md
out="$(python3 "$root/scripts/check_docs.py" item-block-blank.md)" || { echo "FAIL check_docs: a blank line in a list item block ended it: $out"; exit 1; }
# A closing fence less indented than the item ends the block with the item and opens a new plain block.
printf '*   Item\n\n    %stext\n    x\n%s\nAfter.\n' "$fence" "$fence" >item-end-fence.md
out="$(python3 "$root/scripts/check_docs.py" item-end-fence.md)" && { echo "FAIL check_docs: a fence opened after the item end passed"; exit 1; }
grep -q "^item-end-fence.md:5: unclosed fence: $fence$" <<<"$out" || { echo "FAIL check_docs: no unclosed-fence finding: $out"; exit 1; }
# A plain block left open is a finding, except in a review record.
printf 'Text.\n\n%stext\nx\n' "$fence" >unclosed-plain.md
out="$(python3 "$root/scripts/check_docs.py" unclosed-plain.md)" && { echo "FAIL check_docs: an unclosed plain block passed"; exit 1; }
grep -q "^unclosed-plain.md:3: unclosed fence: $fence$" <<<"$out" || { echo "FAIL check_docs: no unclosed-fence finding: $out"; exit 1; }
mkdir -p docs/reviews
cp unclosed-plain.md docs/reviews/diff-review.md
out="$(python3 "$root/scripts/check_docs.py" docs/reviews/diff-review.md)" || { echo "FAIL check_docs: an unclosed plain block in a review record reported problems: $out"; exit 1; }
rm -r docs/reviews

# An HTML block start ends a list item it is not indented into, so the fence after it is no fence in the item.
# <pre> is type 1, <!-- note is type 2 and <div> is type 6. Text follows them, so they are no type 7 start.
# The tags alone on a line are type 7.
n=0
for start in '<pre> code' '<!-- note' '<div> text' '<span>' "<a href=\"x\" title='y'>"; do
  n=$((n + 1))
  printf '*   Item\n%s\n\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$start" "$fence" Users "$fence" >"html-end-$n.md"
  out="$(python3 "$root/scripts/check_docs.py" "html-end-$n.md")" && { echo "FAIL check_docs: a path after $start passed"; exit 1; }
  grep -q "^html-end-$n.md:5: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding after $start: $out"; exit 1; }
done
# A tag four or more spaces past the content of the item that holds the line is paragraph text, not an HTML
# block, so the item stays open and the example fence in it passes.
printf '1.   Item
    <span>

     %stext example
     Read /%s/someone/x.
     %s
' "$fence" Users "$fence" >html-indented.md
out="$(python3 "$root/scripts/check_docs.py" html-indented.md)" || { echo "FAIL check_docs: an indented tag ended the list item: $out"; exit 1; }
# A line with text after a tag, a broken tag, a name that only starts with a block tag name and a table
# row continue the item paragraph, so the example fence stays in the item.
n=0
for start in '<span>x</span> more' '<span x=>' '<prefix' '| a | b |'; do
  n=$((n + 1))
  printf '*   Item\n%s\n\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$start" "$fence" Users "$fence" >"html-lazy-$n.md"
  out="$(python3 "$root/scripts/check_docs.py" "html-lazy-$n.md")" || { echo "FAIL check_docs: $start ended the list item: $out"; exit 1; }
done

# A bare marker after paragraph text opens no list item: - is a setext underline, * continues the paragraph.
printf 'Text\n-\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$fence" Users "$fence" >bare-setext.md
printf 'Text\n*\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$fence" Users "$fence" >bare-star.md
printf '*   Item\n    -\n         %stext example\n         Read /%s/someone/x.\n         %s\n' "$fence" Users "$fence" >bare-in-item.md
# An empty item ends at a blank line.
printf -- '- Item\n-\n\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$fence" Users "$fence" >bare-empty-blank.md
for f in bare-setext.md bare-star.md bare-in-item.md bare-empty-blank.md; do
  out="$(python3 "$root/scripts/check_docs.py" "$f")" && { echo "FAIL check_docs: a path in an indented code block of $f passed"; exit 1; }
  grep -q "^$f:[0-9]*: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding in $f: $out"; exit 1; }
done
# A heading is no paragraph, so a bare marker after it opens an empty item that holds the fence.
printf '# H\n-\n     %stext example\n     Read /%s/someone/x.\n     %s\n' "$fence" Users "$fence" >bare-after-heading.md
out="$(python3 "$root/scripts/check_docs.py" bare-after-heading.md)" || { echo "FAIL check_docs: an empty item after a heading opened no item: $out"; exit 1; }

printf 'See docs/tmp/x, ~/tmp/x, ../home/x and https://example.com/home/x.\n' >path-relative.md
out="$(python3 "$root/scripts/check_docs.py" path-relative.md)" || { echo "FAIL check_docs: relative paths reported problems: $out"; exit 1; }

# Review records skip the wording rules, but not the local path rule, also with no arguments.
mkdir -p docs/reviews docs/tasks/t-1
printf 'It%ss fine here.\n' "'" >docs/reviews/diff-review.md
out="$(python3 "$root/scripts/check_docs.py" docs/reviews/diff-review.md)" || { echo "FAIL check_docs: wording rule ran on a review record: $out"; exit 1; }
out="$(python3 "$root/scripts/check_docs.py" ./docs/reviews/diff-review.md)" || { echo "FAIL check_docs: wording rule ran on a review record named with ./: $out"; exit 1; }
# A task folder is no review record, so the wording rules apply to it.
printf 'It%ss fine here.\n' "'" >docs/tasks/t-1/diff-review.md
out="$(python3 "$root/scripts/check_docs.py" docs/tasks/t-1/diff-review.md)" && { echo "FAIL check_docs: a task folder skipped the wording rules"; exit 1; }
rm -r docs/tasks
# From a subfolder, a path from the repository root names the same file.
mkdir -p sub
out="$(cd sub && python3 "$root/scripts/check_docs.py" docs/reviews/diff-review.md)" || { echo "FAIL check_docs: a repository path from a subfolder failed: $out"; exit 1; }
out="$(cd sub && python3 "$root/scripts/check_docs.py" ../docs/reviews/diff-review.md)" || { echo "FAIL check_docs: a relative path from a subfolder failed: $out"; exit 1; }
rm docs/reviews/diff-review.md
printf 'It%ss in /%s/someone/x.\n' "'" private >docs/reviews/r.md
rm -f ./*.md
out="$(python3 "$root/scripts/check_docs.py")" && { echo "FAIL check_docs: review record with a local path passed"; exit 1; }
grep -q "^docs/reviews/r.md:1: local path" <<<"$out" || { echo "FAIL check_docs: no local-path finding in a review record: $out"; exit 1; }
grep -q 'contraction' <<<"$out" && { echo "FAIL check_docs: wording rule ran on a review record: $out"; exit 1; }

# --comment: only the local path and ai attribution rules, on every line, fenced code included.
printf 'It%ss fine: the reviewer wrote it.\n\n%stext example\nok\n%s\n' "'" "$fence" "$fence" >comment-clean.txt
out="$(python3 "$root/scripts/check_docs.py" --comment comment-clean.txt)" || { echo "FAIL check_docs: a clean comment reported problems: $out"; exit 1; }
printf 'Text.\n\n%stext example\nRead /%s/someone/x.\n%s\n' "$fence" Users "$fence" >comment-path.txt
out="$(python3 "$root/scripts/check_docs.py" --comment comment-path.txt)" && { echo "FAIL check_docs: a comment with a local path passed"; exit 1; }
grep -q "^comment-path.txt:4: local path: '/Users/'" <<<"$out" || { echo "FAIL check_docs: no local-path finding in a comment: $out"; exit 1; }
printf 'Text.\n\nCo-Authored-By: %s\n' "someone" >comment-attribution.txt
out="$(python3 "$root/scripts/check_docs.py" --comment comment-attribution.txt)" && { echo "FAIL check_docs: a comment with an attribution line passed"; exit 1; }
grep -q "^comment-attribution.txt:3: ai attribution" <<<"$out" || { echo "FAIL check_docs: no attribution finding in a comment: $out"; exit 1; }
python3 "$root/scripts/check_docs.py" --comment missing.txt >/dev/null 2>&1
[ $? -eq 2 ] || { echo "FAIL check_docs: an unreadable comment did not exit 2"; exit 1; }
echo "test_check_docs: ok"