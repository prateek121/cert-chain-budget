"""Measure the DER certificate bytes in a local PEM bundle against a size budget."""
import argparse
import base64
import binascii
import json
import subprocess
import sys
from pathlib import Path


BEGIN = b"-----BEGIN CERTIFICATE-----"
END = b"-----END CERTIFICATE-----"


def pem_certificates(data):
    body = None
    for number, line in enumerate(data.splitlines(), 1):
        if line == BEGIN and body is None:
            body = []
        elif line == END and body is not None:
            try:
                yield base64.b64decode(b"".join(body), validate=True)
            except binascii.Error as exc:
                raise ValueError(f"invalid certificate base64 at line {number}") from exc
            body = None
        elif body is not None:
            body.append(line)
        elif line.strip():
            raise ValueError(f"expected a CERTIFICATE block at line {number}")
    if body is not None:
        raise ValueError("unterminated CERTIFICATE block")


def measure(data, budget, openssl):
    if budget < 0:
        raise ValueError("budget must be nonnegative")
    rows = []
    for index, encoded in enumerate(pem_certificates(data), 1):
        result = subprocess.run(
            [openssl, "x509", "-inform", "DER", "-outform", "DER"],
            input=encoded, capture_output=True, timeout=30,
        )
        if not encoded or result.returncode or result.stdout != encoded:
            raise ValueError(f"certificate {index} must contain exactly one DER-encoded X.509 certificate")
        rows.append({"index": index, "der_bytes": len(encoded)})
    if not rows:
        raise ValueError("expected at least one certificate")
    total = sum(row["der_bytes"] for row in rows)
    return {"certificates": rows, "total_der_bytes": total, "budget_bytes": budget,
            "remaining_bytes": budget - total, "within_budget": total <= budget}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--budget", type=int, required=True, metavar="BYTES")
    parser.add_argument("--openssl", default="openssl", metavar="PATH")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--name", help="inventory label to include in the JSON report")
    parser.add_argument("--baseline", type=Path, help="compare with the DER size of a current PEM bundle")
    args = parser.parse_args()
    if args.name is not None and (not args.json or not args.name.strip() or args.name.strip() != args.name):
        parser.error("--name requires --json and a nonempty label without surrounding whitespace")
    try:
        report = measure(args.bundle.read_bytes(), args.budget, args.openssl)
        if args.name:
            report["name"] = args.name
        if args.baseline:
            previous = measure(args.baseline.read_bytes(), args.budget, args.openssl)
            report["baseline_der_bytes"] = previous["total_der_bytes"]
            report["change_bytes"] = report["total_der_bytes"] - previous["total_der_bytes"]
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Cannot measure bundle: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in report["certificates"]:
            print(f"Certificate {row['index']}: {row['der_bytes']} DER bytes")
        print(f"Total: {report['total_der_bytes']} DER bytes")
        if args.baseline:
            print(f"Change from baseline: {report['change_bytes']:+d} DER bytes")
        remaining = report["remaining_bytes"]
        if remaining < 0:
            print(f"Over budget by {-remaining} bytes")
        else:
            print(f"Within budget with {remaining} bytes remaining")
    return int(not report["within_budget"])


if __name__ == "__main__":
    sys.exit(main())
