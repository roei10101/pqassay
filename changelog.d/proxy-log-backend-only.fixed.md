`server.proxy-forwarding` quoted HAProxy's failed *client* handshakes,
logged for pqassay's own probes, as if they were about the application
behind the proxy, and missed the lines that are. It now quotes only lines
about the backend: health check "Server ... is DOWN" reasons, "backend
... has no server available", and request log lines with a 502, 503 or
504 from a backend server.
