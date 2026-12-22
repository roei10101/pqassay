`starttls: smtp` and `starttls: imap` for mail servers. A server that offers
no STARTTLS ends the run with an error that says so, even though s_client
sends a ClientHello anyway. Examples `imap-good`, `imap-broken-curve-list`,
`imap-broken-noble`, `smtp-good` and `smtp-broken-curve-list` (Dovecot,
run without root).
