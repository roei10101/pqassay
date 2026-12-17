// Bun.serve with TLS and Bun's default groups.
Bun.serve({
  port: 8443,
  hostname: "0.0.0.0",
  tls: { cert: Bun.file("/app/cert.pem"), key: Bun.file("/app/key.pem") },
  fetch: () => new Response(`hello from Bun ${Bun.version}\n`),
});
