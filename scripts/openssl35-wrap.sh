#!/bin/sh
exec docker run --rm -v /tmp:/tmp pq-openssl35 openssl "$@"
