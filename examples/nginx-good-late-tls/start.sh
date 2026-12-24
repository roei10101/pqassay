#!/bin/sh
# The port accepts TCP connections for 15 s before nginx starts, and closes
# each one at once: a launcher that binds first, or a server that loads its
# certificates after binding. pqassay must wait for a TLS answer, not only
# for an accepted connection.
perl -MIO::Socket::INET -e '
  my $s = IO::Socket::INET->new(LocalPort => 8443, Listen => 16, ReuseAddr => 1) or die "$!\n";
  $s->timeout(1);
  my $end = time + 15;
  while (time < $end) { my $c = $s->accept; close $c if $c }
'
exec nginx -c /etc/nginx/pqassay.conf
