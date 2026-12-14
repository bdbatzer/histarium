// Histarium's service worker (served at /sw.js so its scope is the whole app). It only shows Web Push notifications
// and opens the app when one is tapped: no caching, no fetch handler. A notice carries a kind, a sandbox and a session
// (shared_data.operator_api.PushNotice), never content; the text shown is fixed per kind.
"use strict";

const TEXT = {
  approval_needed: ["Approval needed", "A session is waiting for your answer."],
  turn_finished: ["Turn finished", "A session finished its turn."],
  turn_failed: ["Turn failed", "A session's turn ended with an error."],
  security_stop: ["Security stop", "A sandbox was frozen."],
  budget_reached: ["Budget reached", "A run is waiting for you to continue it."],
  test: ["Notifications are on", "Histarium can reach this device."],
};
const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const SESSION_ID = /^[a-z0-9][a-z0-9-]{6,62}[a-z0-9]$/;

self.addEventListener("push", (event) => {
  let notice = {};
  try {
    notice = event.data ? event.data.json() : {};
  } catch {
    notice = {};
  }
  const [title, body] = TEXT[notice.kind] || ["Histarium", "Something needs your attention."];
  const params = new URLSearchParams();
  const sandbox = typeof notice.sandbox === "string" && SLUG.test(notice.sandbox) ? notice.sandbox : null;
  const session = typeof notice.session_id === "string" && SESSION_ID.test(notice.session_id) ? notice.session_id : null;
  if (sandbox) params.set("sandbox", sandbox);
  if (sandbox && session) params.set("session", session);
  const query = params.toString();
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag: `${notice.kind}:${sandbox || ""}:${session || ""}`, // a newer notice for the same thing replaces it
      icon: "/static/icons/icon-192.png",
      data: { url: query ? `/?${query}` : "/" },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || "/";
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const client of windows) {
        if (new URL(client.url).origin !== self.location.origin) continue;
        client.postMessage({ type: "open", url });
        return client.focus();
      }
      return self.clients.openWindow(url);
    })(),
  );
});
