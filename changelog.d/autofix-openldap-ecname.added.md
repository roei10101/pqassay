Verified fixes: OpenLDAP `TLSECName` (slapd.conf, quoted) and
`olcTLSECName` (cn=config LDIF) get the hybrid group first in its own
tuple (example `ldap-broken-ecname`). `.ldif` files are now searched for
configuration hints too.
