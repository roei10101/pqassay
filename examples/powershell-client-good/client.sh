#!/bin/sh
# Trust the test CA for this run only, then hand over to PowerShell.
export SSL_CERT_FILE="$PQASSAY_CA_FILE"
exec pwsh -NoProfile -NonInteractive -File /app/client.ps1
