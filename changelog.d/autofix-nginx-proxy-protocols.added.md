Verified fixes: nginx `proxy_ssl_protocols` without TLSv1.3 (the versions
nginx uses towards the proxied application) gets TLSv1.3 added, like
`ssl_protocols`. New example `proxy-broken-upstream-tls12`.
