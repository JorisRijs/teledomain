#!/bin/sh
# Builds the Linux binary that main.tf uploads.
set -eu
cd "$(dirname "$0")"
docker build --platform linux/amd64 -t teledomain:amd64 ../..
id=$(docker create --platform linux/amd64 teledomain:amd64)
trap 'docker rm "$id" >/dev/null' EXIT
mkdir -p build
docker cp "$id:/usr/local/bin/teledomain" build/teledomain
