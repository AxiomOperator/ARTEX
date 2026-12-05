const $ = (id) => document.getElementById(id);

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`);
  if (st.lastError) lines.push(st.lastError);
  $("status").textContent = lines.join("\n");
  $("error").textContent = st.capturing ? "" : (st.lastError || "");
}

// tokenKind reads the (unverified) audience of a pasted JWT so the popup can
// warn when it is the operator's full session token rather than an extension
// token. The server is what enforces the difference; this is only a hint.
function tokenKind(tok) {
  try {
    const part = tok.split(".")[1] || "";
    const json = atob(part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "="));
    const aud = [].concat(JSON.parse(json).aud || []);
    if (aud.includes("artex-extension")) return "extension";
    return "session";
  } catch (_) {
    return "unknown";
  }
}

function showTokenWarning(token) {
  $("warn").textContent = token && tokenKind(token) === "session" ? SESSION_TOKEN_WARNING : "";
}

const SESSION_TOKEN_WARNING =
  "This is your full ARTEX session token. Create an extension token instead " +
  "(Traffic page → Extension token): it can only upload captured traffic.";

$("save").addEventListener("click", async () => {
  const serverUrl = $("serverUrl").value.trim();
  const urlErr = artexServerUrlError(serverUrl);
  if (urlErr) {
    $("error").textContent = urlErr;
    return;
  }
  const token = $("token").value.trim();
  $("error").textContent = "";
  showTokenWarning(token);
  await chrome.storage.local.set({ serverUrl, token });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) $("error").textContent = out.error || "failed to start";
  refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

(async () => {
  const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  showTokenWarning(token);
  refreshState();
  setInterval(refreshState, 1500);
})();
