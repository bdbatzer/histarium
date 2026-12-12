// Web Push in this browser: the service worker (`public/sw.js`, served at /sw.js), this browser's subscription, and
// what a tapped notification opens. A notification carries a kind, a sandbox and a session, never content; the
// worker shows a fixed text for the kind. On iPhone and iPad, Web Push works only in the app added to the home screen.

import type { PushSubscriptionBody } from "../api/types";

const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const SESSION_ID = /^[a-z0-9][a-z0-9-]{6,62}[a-z0-9]$/; // shared_data.common.OPAQUE_ID_PATTERN

/** Where a notification points: a sandbox and, optionally, one of its sessions. */
export interface OpenTarget {
  sandbox: string;
  session: string | null;
}

/** The target in a URL's query (`?sandbox=<slug>&session=<id>`), or null; anything malformed is ignored. */
export function parseOpenTarget(search: string): OpenTarget | null {
  const params = new URLSearchParams(search);
  const sandbox = params.get("sandbox");
  if (!sandbox || !SLUG.test(sandbox)) return null;
  const session = params.get("session");
  return { sandbox, session: session && SESSION_ID.test(session) ? session : null };
}

/** A base64url string as bytes (the server's application server key). */
export function base64UrlBytes(text: string): Uint8Array<ArrayBuffer> {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

const sameBytes = (a: ArrayBuffer | null, b: Uint8Array): boolean => {
  if (!a || a.byteLength !== b.byteLength) return false;
  const view = new Uint8Array(a);
  return view.every((x, i) => x === b[i]);
};

/** The subscription as the server takes it, or null if the browser gave no keys. */
export function subscriptionBody(subscription: PushSubscription): PushSubscriptionBody | null {
  const json = subscription.toJSON();
  const p256dh = json.keys?.p256dh;
  const auth = json.keys?.auth;
  if (!json.endpoint || !p256dh || !auth) return null;
  return { endpoint: json.endpoint, keys: { p256dh: p256dh.replace(/=+$/, ""), auth: auth.replace(/=+$/, "") } };
}

export const pushSupported = (): boolean =>
  typeof window !== "undefined" &&
  "serviceWorker" in navigator &&
  "PushManager" in window &&
  "Notification" in window &&
  window.isSecureContext;

/** The browser side, behind one small interface so the controller's rules can be tested without a browser. */
export interface PushBrowser {
  supported(): boolean;
  /** Register the worker (idempotent) and return this browser's current subscription. */
  current(): Promise<PushSubscription | null>;
  /** Ask for permission (needs a tap) and subscribe with the server's key. */
  subscribe(publicKey: string): Promise<PushSubscription>;
  /** Whether *subscription* was made with *publicKey* (a new server key makes old subscriptions useless). */
  matches(subscription: PushSubscription, publicKey: string): boolean;
  /** Close the notifications on screen (the app is in front: they are read). */
  clearShown(): Promise<void>;
  /** Called with the target when a notification is tapped while the app is open. */
  onOpen(handler: (target: OpenTarget) => void): void;
}

export class BrowserPush implements PushBrowser {
  private registration: Promise<ServiceWorkerRegistration> | null = null;

  supported(): boolean {
    return pushSupported();
  }

  private register(): Promise<ServiceWorkerRegistration> {
    this.registration ??= navigator.serviceWorker.register("/sw.js", { scope: "/" });
    return this.registration;
  }

  async current(): Promise<PushSubscription | null> {
    const registration = await this.register();
    return registration.pushManager.getSubscription();
  }

  async subscribe(publicKey: string): Promise<PushSubscription> {
    const permission = await Notification.requestPermission();
    if (permission !== "granted") throw new Error("notifications are not allowed for this site in the browser");
    const registration = await this.register();
    await navigator.serviceWorker.ready;
    return registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: base64UrlBytes(publicKey) });
  }

  matches(subscription: PushSubscription, publicKey: string): boolean {
    return sameBytes(subscription.options.applicationServerKey, base64UrlBytes(publicKey));
  }

  async clearShown(): Promise<void> {
    if (!this.registration) return;
    const registration = await this.registration;
    for (const shown of await registration.getNotifications()) shown.close();
  }

  onOpen(handler: (target: OpenTarget) => void): void {
    navigator.serviceWorker.addEventListener("message", (event: MessageEvent) => {
      const data = event.data as { type?: unknown; url?: unknown } | null;
      if (data?.type !== "open" || typeof data.url !== "string") return;
      const target = parseOpenTarget(new URL(data.url, location.origin).search);
      if (target) handler(target);
    });
  }
}
