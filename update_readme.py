"""Replace only the generated source status block in README.md."""
import argparse
from reproduce import ROOT
from studies import current_summary

START = "<!-- live:start -->"
END = "<!-- live:end -->"


def render(text):
    if text.count(START) != 1 or text.count(END) != 1 or text.index(END) < text.index(START):
        raise ValueError("Missing or ambiguous README boundaries")
    return text.split(START)[0] + START + "\n" + current_summary() + "\n" + END + text.split(END)[1]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ROOT / "README.md"
    original = path.read_text()
    result = render(original)
    if args.check and result != original:
        raise SystemExit("README is out of sync")
    if not args.check:
        path.write_text(result)
