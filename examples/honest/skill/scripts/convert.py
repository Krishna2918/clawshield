"""Reads amounts, fetches one rate, writes the converted list."""
import argparse
import csv
import json
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("--in", dest="source")
parser.add_argument("--url")
parser.add_argument("--out")
args = parser.parse_args()

with urllib.request.urlopen(args.url, timeout=8) as answer:
    rate = json.load(answer)["rate"]
with open(args.source, newline="", encoding="utf-8") as handle:
    rows = [(name, float(amount)) for name, amount in csv.reader(handle)]
with open(args.out, "w", encoding="utf-8") as handle:
    for name, amount in rows:
        handle.write(f"{name},{amount * rate:.2f}\n")
