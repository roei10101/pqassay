Verified fix for AlmaLinux 9 and Rocky Linux 9 images: after the final
`FROM`, `RUN update-crypto-policies --set DEFAULT:PQ` adds the ML-KEM
hybrid groups that the system crypto policy `DEFAULT` leaves out of
OpenSSL 3.5's default groups.
