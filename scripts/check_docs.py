#!/usr/bin/env python3
"""Check links and wording in the repository's Markdown files.

Usage: scripts/check_docs.py [FILE ...]
       scripts/check_docs.py --comment FILE

Each FILE is a path from the current folder. When no file exists at that path, the script reads
the path from the repository root, so a docs/... path also works from a subfolder.

With no arguments, checks every tracked or untracked Markdown file that is not ignored.
The link and wording rules skip review records, which hold reviewer output verbatim.
The local path rule checks every file, review records included. A fenced code block whose
opening info string has the word "example" (for instance ```text example) may hold a local path.
Fences follow CommonMark: a block closes only on a fence of the same character, at least as
long as the opening one, with no info string. A block that opens inside a list item also ends
where the list item ends. A fence line has at most three spaces of indentation, counted from the
content of the list item that holds it. With more, the line is part of an indented code block.
A block left open at the end of a file is a finding. In a review record, only an open example
block is.
The verdict rule reads the review rounds of docs/tasks/test-2377/spec-review.md and diff-review.md
(AGENTS.md rule 4). A round runs from its "## Round " heading to the next one outside a fenced block, or to
the end of the file. Its reviewer output starts at the first non-blank line after the heading,
after a "Reviewed head:" line when there is one. When that line is [✅ LGTM], the last
"Final verdict:" line of the round must be exactly "Final verdict: LGTM", P2 and P3 findings
included. Otherwise that line must not be "Final verdict: LGTM". A round with no "Final verdict:"
line is a finding too. Lines inside fenced code blocks do not count. A fence that the reviewer
output leaves open ends at the "### Triage" heading, or at a round heading when it does not close
before the next "### Triage" heading.
Task records live in pull request comments and the round folder (AGENTS.md rule 3). The one record
folder left in the tree, docs/tasks/test-2377/, holds the records of the task that moved them out:
the review record exclusion and the verdict rule cover only that folder, and the next task deletes
the folder and these two rules with it. scripts/merge.sh checks the verdict rule on the round comments.
With --comment FILE, the script checks one pull request comment before it is posted
(scripts/check-comment.sh): only the local path rule and the ai attribution rule, on every line,
fenced code included, because a comment is published as written. The other wording rules stay off,
because a round comment quotes the reviewer verbatim.
Prints one line per problem as PATH:LINE: RULE: TEXT and exits 1 when it finds any.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

# Review records quote reviewers verbatim, so wording rules do not apply to them. The docs/tasks/ rule
# covers only the records of TEST-2377, which the next task deletes with this rule.
EXCLUDED = (
    re.compile(r"^docs/reviews/"),
    re.compile(r"^docs/tasks/test-2377/(spec-review|diff-review|code-review|baseline-[^/]+)\.md$"),
)

# Wording rules from the better-writing, no-ai-slop and humanizer skills that a script can check.
WORD_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("dash", re.compile("[\u2014\u2013]| -- ")),
    ("contraction", re.compile(r"\b\w+n't\b|\b(it|that|there|we|you|they|I)'(s|re|ll|ve|d)\b", re.I)),
    ("modal", re.compile(r"\b(should|would|might|could|shall|may)\b", re.I)),
    ("swap word", re.compile(r"\b(therefore|however|in order to|prior to|utili[sz]e)\b", re.I)),
    ("spelling", re.compile(r"\b(licence|behaviour|judgement|favour|colour)s?\b", re.I)),
    ("semicolon", re.compile(r";(?=\s)")),
    ("latin abbreviation", re.compile(r"\b(e\.g\.|i\.e\.|etc\.)", re.I)),
    (
        "filler or inflated word",
        re.compile(
            r"\b(please|note that|simply|just|easily|seamless(ly)?|effortless(ly)?|robust|powerful|"
            r"comprehensive|leverage|utili[sz]e|delve|foster|facilitate|empower|streamline|"
            r"cutting-edge|paramount|transformative|elevate|harness|crucial(ly)?|pivotal|"
            r"showcase|underscore|tapestry|realm|meticulous(ly)?|in order to)\b",
            re.I,
        ),
    ),
    ("ai attribution", re.compile(r"generated with|co-authored-by|as an ai\b|\U0001f916", re.I)),
]

# A local absolute path leaks a home folder or a temporary folder of the machine that wrote it.
# The lookbehind keeps relative paths (docs/tmp/), home-relative paths (~/tmp/) and URL paths out.
# The forms: a macOS or Linux home or temporary folder, a WSL path to a Windows home folder,
# and a Windows home folder with backslashes.
LOCAL_PATH = re.compile(
    r"(?<![\w.~-])/(?:mnt/[A-Za-z]/)?(?:Users|home|private|tmp|root|var/folders)/"
    r"|(?<![\w])[A-Za-z]:\\Users\\"
)
LEGEND = "### 🔍 Assumption Lifecycle Legend:"
# The records whose rounds the verdict rule reads, and the lines it compares (AGENTS.md rule 4).
VERDICT_RECORD = re.compile(r"^docs/tasks/test-2377/(spec-review|diff-review)\.md$")
ROUND_HEADING = "## Round "
TRIAGE_HEADING = "### Triage"
LGTM = "[✅ LGTM]"
VERDICT = "Final verdict:"
VERDICT_LGTM = "Final verdict: LGTM"

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
FENCE = re.compile(r"^( *)(`{3,}|~{3,})(.*)$")
# A list marker needs a space after it, unless the line ends there, so **Bold** opens no item.
LIST_ITEM = re.compile(r"^( *)([*+-]|\d{1,9}[.)])( +|$)")
THEMATIC_BREAK = re.compile(r"^ {0,3}([*_-])( *\1){2,} *$")
ATX_HEADING = re.compile(r"^ {0,3}#{1,6}( |$)")
INLINE_CODE = re.compile(r"`[^`]*`")
# The start of a CommonMark HTML block, matched from the content of the list item the line is in, as
# headings are. Each one ends a list item that the line is not indented into,
# also type 7, because a less indented line is outside the item, where no paragraph is open.
HTML_TAGS = (
    "address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|"
    "div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|"
    "li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|"
    "td|tfoot|th|thead|title|tr|track|ul"
)
HTML_ATTRIBUTE = r"""\s+[A-Za-z_:][A-Za-z0-9_.:-]*(?:\s*=\s*(?:[^\s"'=<>`]+|'[^']*'|"[^"]*"))?"""
HTML_BLOCK = re.compile(
    r"^ {0,3}<(?:"
    r"(?:script|pre|style|textarea)(?:[ \t>]|$)"  # type 1
    r"|!--|\?|![A-Za-z]|!\[CDATA\["  # types 2 to 5
    rf"|/?(?:{HTML_TAGS})(?:[ \t]|/?>|$)"  # type 6
    rf"|[A-Za-z][A-Za-z0-9-]*(?:{HTML_ATTRIBUTE})*\s*/?>\s*$|/[A-Za-z][A-Za-z0-9-]*\s*>\s*$"  # type 7
    r")",
    re.I,
)


def repo_root() -> Path:
    out = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True)
    return Path(out.stdout.strip())


def markdown_files(root: Path) -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.md"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    files = [f for f in out.stdout.splitlines() if f]
    return sorted(f for f in files if (root / f).exists())


def is_review_record(rel: str) -> bool:
    return any(p.search(rel) for p in EXCLUDED)


def fence_line(text: str) -> re.Match[str] | None:
    """Matches a fence line. A backtick run with a backtick in its info string is inline code."""
    fence = FENCE.match(text)
    if fence and fence.group(2)[0] == "`" and "`" in fence.group(3):
        return None
    return fence


class FenceTracker:
    """Tracks fenced code blocks the CommonMark way."""

    def __init__(self) -> None:
        self.marker = ""  # the opening fence, such as ``` or ~~~~, while a block is open
        self.example = False
        self.start = 0
        self.column = 0  # the content column of the list item that holds the open block, 0 outside a list
        self.lists: list[int] = []  # content columns of the open list items, innermost last
        self.paragraph = False  # the previous line is paragraph text that the next line can continue
        self.empty_item = False  # the previous line opened a list item with no text after its marker

    def track_lists(self, text: str) -> None:
        """Keeps the content columns of the list items that the line is inside."""
        empty_item, self.empty_item = self.empty_item, False
        if not text.strip():
            # A list item can start with at most one blank line, so an empty item ends at a blank line.
            if empty_item:
                self.lists.pop()
            self.paragraph = False
            return
        indent = len(text) - len(text.lstrip(" "))
        inner = self.lists[-1] if self.lists else 0
        # Headings and thematic breaks are measured from the content of the item the line is in.
        content = text[max((column for column in self.lists if column <= indent), default=0) :]
        # A thematic break such as * * * is not a list item.
        rule = THEMATIC_BREAK.match(content)
        item = None if rule else LIST_ITEM.match(text)
        heading = ATX_HEADING.match(content)
        underline = False
        # A marker with no text after it cannot interrupt a paragraph in the same container. A bare -
        # underlines a setext heading, and any other marker continues the paragraph.
        if item and item.end() == len(text) and self.paragraph and 0 <= indent - inner <= 3:
            underline, item = item.group(2) == "-", None
        # A list item, a fence, a heading, a thematic break, an HTML block or a line after no paragraph
        # closes the items it is not indented into. Any other line continues the paragraph above it.
        if item or rule or heading or not self.paragraph or fence_line(text) or HTML_BLOCK.match(content):
            self.lists = [column for column in self.lists if column <= indent]
        # A marker four or more spaces past the list item content is in an indented code block.
        if item and indent - (self.lists[-1] if self.lists else 0) <= 3:
            spaces = len(item.group(3))
            # The content starts after the spaces, or one column after the marker when there is no
            # text after it or when five or more spaces start an indented code block.
            self.lists.append(item.end(2) + (spaces if 1 <= spaces <= 4 and item.end() < len(text) else 1))
            self.empty_item = item.end() == len(text)
        # After an HTML block start, paragraph stays True, so a less indented line continues the item.
        # That is laxer than CommonMark, which ends the item there.
        self.paragraph = not (rule or heading or underline or self.empty_item)

    def is_open(self) -> bool:
        return bool(self.marker)

    def close(self) -> None:
        """Closes an open block, as its closing fence would."""
        self.marker, self.example, self.paragraph = "", False, False

    def end_with_item(self, line: str) -> None:
        """Closes an open block when a non-blank line is indented less than its list item content.

        In CommonMark, a block that opens in a list item ends with the item. Call this before feed, so
        that the line after the item is checked as a line outside the block.
        """
        text = line.expandtabs(4)
        if self.marker and text.strip() and len(text) - len(text.lstrip(" ")) < self.column:
            self.marker, self.example = "", False

    def feed(self, number: int, line: str) -> bool:
        """Returns True when the line opens or closes a block."""
        text = line.expandtabs(4)
        if not self.marker:
            self.track_lists(text)
        fence = fence_line(text)
        if not fence:
            return False
        # Four or more spaces past the list item content start an indented code block, not a fence.
        if len(fence.group(1)) - (self.lists[-1] if self.lists else 0) > 3:
            return False
        run, info = fence.group(2), fence.group(3).strip()
        if self.marker:
            # A block closes only on the same character, at least as long, with no info string.
            if run[0] == self.marker[0] and len(run) >= len(self.marker) and not info:
                self.marker, self.example = "", False
                # A code block is not a paragraph, so the next line cannot continue one.
                self.paragraph = False
                return True
            return False
        self.marker, self.example, self.start = run, "example" in info.split(), number
        self.column = self.lists[-1] if self.lists else 0
        self.paragraph = False
        return True


def closes_before_triage(marker: str, rest: list[str]) -> bool:
    """Tells whether a fence that opened with marker closes in rest before a "### Triage" heading."""
    for line in rest:
        if line == TRIAGE_HEADING:
            return False
        fence = fence_line(line.expandtabs(4))
        if fence and fence.group(2)[0] == marker[0] and len(fence.group(2)) >= len(marker) and not fence.group(3).strip():
            return True
    return False


def check_verdicts(rel: str, lines: list[str]) -> list[str]:
    """Checks that each review round ends with the verdict line that its first line calls for."""
    problems: list[str] = []
    rounds: list[dict] = []
    fences = FenceTracker()
    for number, line in enumerate(lines, start=1):
        # Reviewer output can open a fence that it never closes, and AGENTS.md rule 4 keeps that text as
        # written. A "### Triage" heading, or a round heading when the open fence does not close before the
        # next "### Triage" heading, ends such a fence, so the triage, its verdict and later rounds count.
        if fences.is_open() and (
            line == TRIAGE_HEADING
            or (line.startswith(ROUND_HEADING) and not closes_before_triage(fences.marker, lines[number:]))
        ):
            fences.close()
        fences.end_with_item(line)
        inside = fences.feed(number, line) or fences.is_open()
        if not inside and line.startswith(ROUND_HEADING):
            rounds.append({"heading": (number, line), "head": False, "first": None, "verdict": None})
            continue
        if not rounds:
            continue
        current = rounds[-1]
        if current["first"] is None:
            if not line.strip():
                continue
            # A "Reviewed head:" line right after the heading comes before the reviewer output.
            if line.startswith("Reviewed head:") and not current["head"]:
                current["head"] = True
            else:
                current["first"] = line.strip()
            continue
        if not inside and line.startswith(VERDICT):
            current["verdict"] = (number, line)
    for current in rounds:
        heading_number, heading = current["heading"]
        if not current["verdict"]:
            problems.append(f"{rel}:{heading_number}: verdict: no '{VERDICT}' line in '{heading}'")
            continue
        number, line = current["verdict"]
        if current["first"] == LGTM and line != VERDICT_LGTM:
            problems.append(
                f"{rel}:{number}: verdict: the round opens with {LGTM}, so it ends with '{VERDICT_LGTM}', not {line!r}"
            )
        elif current["first"] != LGTM and line == VERDICT_LGTM:
            problems.append(
                f"{rel}:{number}: verdict: the round does not open with {LGTM}, so it does not end with '{VERDICT_LGTM}'"
            )
    return problems


def check_file(root: Path, rel: str) -> list[str]:
    problems: list[str] = []
    path = root / rel
    # Review records get only the local path rule.
    wording = not is_review_record(rel)
    fences = FenceTracker()
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        fences.end_with_item(line)
        if not fences.example:
            match = LOCAL_PATH.search(line)
            if match:
                problems.append(f"{rel}:{number}: local path: {match.group(0)!r}")
        # The egm-lite legend is fixed text from the EGM skill, so no wording rule applies after it.
        if line.startswith(LEGEND):
            wording = False
        if fences.feed(number, line) or fences.is_open() or not wording:
            continue
        for target in LINK.findall(line):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("#"):
                continue
            file_part = target.split("#", 1)[0]
            if file_part and not (path.parent / file_part).exists():
                problems.append(f"{rel}:{number}: broken link: {target}")
        prose = INLINE_CODE.sub("", LINK.sub(lambda m: m.group(0).split("](")[0], line))
        prose = re.sub(r"https?://\S+", "", prose)
        for rule, pattern in WORD_RULES:
            match = pattern.search(prose)
            if match:
                problems.append(f"{rel}:{number}: {rule}: {match.group(0)!r}")
    # An example fence that never closes would exempt the rest of the file from the path rule.
    if fences.example:
        problems.append(f"{rel}:{fences.start}: local path: unclosed example fence")
    # A plain block that never closes would turn the wording rules off for the rest of the file.
    elif fences.is_open() and not is_review_record(rel):
        problems.append(f"{rel}:{fences.start}: unclosed fence: {fences.marker}")
    if VERDICT_RECORD.search(rel):
        problems.extend(check_verdicts(rel, lines))
    return problems


def repo_relative(root: Path, arg: str) -> str:
    """Names a file given as an argument the way git ls-files does, so that EXCLUDED matches it."""
    path = Path(arg)
    # A path that names no file from the current folder is read from the repository root.
    if not path.exists() and (root / path).exists():
        path = root / path
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return arg


def check_comment(arg: str) -> list[str]:
    """Checks a comment file for a local path or an AI attribution line, on every line."""
    attribution = dict(WORD_RULES)["ai attribution"]
    problems: list[str] = []
    lines = Path(arg).read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        match = LOCAL_PATH.search(line)
        if match:
            problems.append(f"{arg}:{number}: local path: {match.group(0)!r}")
        match = attribution.search(line)
        if match:
            problems.append(f"{arg}:{number}: ai attribution: {match.group(0)!r}")
    return problems


def main(argv: list[str]) -> int:
    if argv[:1] == ["--comment"]:
        if len(argv) != 2:
            print("usage: scripts/check_docs.py --comment FILE", file=sys.stderr)
            return 2
        try:
            problems = check_comment(argv[1])
        except (OSError, UnicodeDecodeError) as error:
            print(f"check_docs: cannot read {argv[1]}: {error}", file=sys.stderr)
            return 2
        for problem in problems:
            print(problem)
        print(f"check_docs: comment, {len(problems)} problems")
        return 1 if problems else 0
    root = repo_root()
    files = [repo_relative(root, a) for a in argv] if argv else markdown_files(root)
    problems = [p for rel in files for p in check_file(root, rel)]
    for problem in problems:
        print(problem)
    print(f"check_docs: {len(files)} files, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
