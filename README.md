# Certificate Chain Budget

Check whether a proposed certificate bundle fits a byte budget before deploying it. This offline CLI decodes each public PEM certificate, parses it with OpenSSL's X.509 reader, verifies that the DER output matches the decoded input, and sums the per-certificate sizes. It can help compare certificate configurations during a post-quantum migration.

## Try the example

Requires Python 3.9+ and a local OpenSSL executable with support for the certificate formats you supply. No Python packages are required.

    python3 tool.py examples/demo-chain.pem --budget 2048

The checked-in synthetic example contains a 691-byte service certificate and a 690-byte issuer certificate. The 1,381-byte total leaves 667 bytes of this example budget. Choose an operational limit appropriate to your own environment.

    python3 tool.py examples/demo-chain.pem --budget 1300 --json

This example reports an 81-byte overage and exits 1. Integrate the command into CI using its exit code. A bundle at or below budget returns 0, a valid bundle over budget returns 1, and malformed input or an unavailable parser returns 2. Use `--openssl /path/to/openssl` to select a specific binary.

## Check a renewal candidate

Suppose the team responsible for `payroll-proxy` has an 8,192-byte DER budget and wants to compare the current RSA bundle with an ML-DSA-65 candidate. Run this example with OpenSSL 3.5+ from the checkout.

```sh
python3 tool.py examples/demo-ml-dsa-chain.pem --baseline examples/demo-chain.pem --budget 8192 --name payroll-proxy --json
```

| Measurement | DER bytes |
| --- | ---: |
| Current bundle | 1,381 |
| Candidate bundle | 11,013 |
| Increase | 9,632 |
| Over budget | 2,821 |

The command exits 1 because the candidate exceeds the budget. Only the candidate determines this outcome. If either bundle cannot be parsed, the command exits 2 without writing a partial report.

To see whether the team also needs to schedule a review, [join the result to a renewal inventory](https://github.com/prateek121/cert-expiry-calendar#review-renewal-timing-and-chain-size). The optional `--name` field must match an inventory label exactly. It identifies the asset you intend to review and is never inferred from a certificate. Use a trusted local report and keep internal labels private.

## Measurement scope

Supply a PEM bundle with one or more CERTIFICATE blocks in the order you intend to measure. Every supplied certificate counts, including repeated certificates and any root certificate you include. PEM labels, base64 wrapping and whitespace between blocks do not count. Embedded prose, keys and unrelated PEM objects are rejected.

The total measures certificate DER payloads. TLS framing, per-certificate extensions, compression, handshake signatures and network overhead all affect actual wire size. This tool does not connect to a host or determine which certificates a peer sends. OpenSSL parsing checks structure. Trust, signatures, certificate order, hostname matching and validity dates require independent checks.

## Fixtures and tests

The checked-in certificates contain synthetic public data. Their validity dates do not affect size measurement. To generate a fresh RSA example with separate temporary keys:

    sh examples/generate.sh > fresh-chain.pem
    python3 tool.py fresh-chain.pem --budget 2048
    python3 -m unittest -v

Key generation uses a private temporary directory. The script prints only the two public certificates and cleans up its temporary files on normal exit. Regenerated sizes may vary by OpenSSL version and configuration.

## Compare a PQ signature chain

With OpenSSL 3.5+, run the same check on the included two-certificate ML-DSA-65 fixture:

    python3 tool.py examples/demo-ml-dsa-chain.pem --budget 65536 --json

This fixture contains 11,013 DER bytes versus 1,381 in the bundled RSA example. These are measurements of two specific synthetic bundles. Certificates issued by your CA may have different extensions, key parameters and chain lengths. To regenerate a fresh synthetic PQ example, run `sh examples/generate.sh ml-dsa > fresh-pq.pem` with OpenSSL 3.5+ on PATH. For staged deployment and rollback guidance, see the [enterprise PQC migration kit](https://github.com/prateek121/enterprise-pqc-migration).
