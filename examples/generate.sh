#!/bin/sh
# Write two public demo certificates to stdout. Keep temporary keys private.
set -eu
case "${1:-rsa}" in
    rsa) algorithm=rsa:2048 ;;
    ml-dsa) algorithm=ML-DSA-65 ;;
    *) echo "Usage: sh examples/generate.sh [rsa|ml-dsa]" >&2; exit 2 ;;
esac
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
openssl req -x509 -newkey "$algorithm" -nodes -keyout ca.key -out ca.pem \
    -days 30 -subj '/CN=Budget Demo CA'
openssl req -new -newkey "$algorithm" -nodes -keyout leaf.key -out leaf.csr \
    -subj '/CN=service.example.invalid'
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 2 \
    -days 7 -out leaf.pem
cat leaf.pem ca.pem
