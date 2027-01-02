New warning server.split-records: the default ClientHello sent in 512-byte TLS
records must get the hybrid group as in one record. The hybrid key share makes
the ClientHello about 1.5 KB, and Apache Tomcat up to 10.1.63, 11.0.30 and
9.0.125 closes the connection when it continues in a second record. Reported
only when it warns; new example tomcat-weak-split-records.
