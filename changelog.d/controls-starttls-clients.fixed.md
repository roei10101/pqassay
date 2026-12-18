Over STARTTLS (`starttls:`), the known-answer controls ran the Go, rustls,
Java and BoringSSL clients, whose images such a run does not pull, so a
PostgreSQL run could end inconclusive on a fresh machine. The controls now
use the same clients as the checks.
