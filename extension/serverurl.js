// Shared by popup.js and background.js. The extension sends a full ARTEX
// session token with every ingest request, so the server URL must be https,
// except for an ARTEX running on this machine.
// Returns null when url is acceptable, otherwise a message for the operator.
function artexServerUrlError(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return "Enter a full ARTEX URL, e.g. https://artex.example.com or http://localhost:8787.";
  }
  if (u.username || u.password) return "The ARTEX URL must not contain credentials.";
  if (u.protocol === "https:") return null;
  const local = ["localhost", "127.0.0.1", "[::1]"];
  if (u.protocol === "http:" && local.includes(u.hostname)) return null;
  if (u.protocol === "http:") {
    return "Refusing plain http:// for a remote ARTEX: the session token would travel unencrypted. Use https:// (http is allowed only for localhost, 127.0.0.1 and [::1]).";
  }
  return "The ARTEX URL must start with https:// (or http:// for localhost).";
}
globalThis.artexServerUrlError = artexServerUrlError;
