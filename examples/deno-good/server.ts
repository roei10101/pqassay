// Deno.serve with TLS. Deno exposes no setting for key exchange groups;
// the Deno release decides them.
Deno.serve(
  {
    port: 8443,
    hostname: "0.0.0.0",
    cert: Deno.readTextFileSync("/app/cert.pem"),
    key: Deno.readTextFileSync("/app/key.pem"),
  },
  () => new Response(`hello from Deno ${Deno.version.deno}\n`),
);
