Verified fixes for Dovecot's `ssl_curve_list` without a hybrid group (puts
`X25519MLKEM768` first in its own tuple). Examples `imap-broken-curve-list`
and `smtp-broken-curve-list`.
