Waiting for a server application to accept connections no longer aborts
the run (exit 2) when one readiness attempt stalls for 20 s on a loaded
machine. A stalled attempt now counts as "not ready yet" and is removed,
and the wait goes on until the start-up timeout.
