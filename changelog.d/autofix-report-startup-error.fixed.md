When a tried fix stops the application from starting, the "No verified
fix" report now shows the application's last output lines (for example a
setting its version does not know) instead of guessing that the TLS
library is too old. The JSON result carries them in `fixes.error_output`.
