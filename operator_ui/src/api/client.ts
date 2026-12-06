// HTTP client for the operator API.
//
// - Every request carries `X-Histarium-CSRF: 1` (the guard refuses state-changing requests without it; the
//   browser adds `Origin` itself) and `credentials: same-origin` (the session cookie).
// - JSON bodies are sent as `application/json`; raw bodies (attachments) with their own content type.
// - A 403 `step_up_required` carries WebAuthn options bound to exactly that action. The registered step-up
//   handler runs a passkey assertion with them and, only if that succeeds, the same request is sent ONCE
//   more with the assertion in `X-Histarium-Step-Up` (base64url JSON). A second `step_up_required` is an
//   error, not a loop. Each action gets its own assertion; concurrent prompts are queued, never shared.
// - A 401 tells the UI the session is gone.
// Nothing here assumes success: callers get the parsed body of a 2xx answer or an ApiError.

export const CSRF_HEADER = "X-Histarium-CSRF";
export const STEP_UP_HEADER = "X-Histarium-Step-Up";

/** What the server sends with `step_up_required`: a description to show and the WebAuthn request options. */
export interface StepUpChallenge {
  action: string;
  options: Record<string, unknown>;
}

/** The host launcher's refusal as the control plane passed it on: a closed reason code and a fixed one-line message. */
export interface LauncherRefusal {
  reason: string;
  message: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string | null;
  readonly stepUp: StepUpChallenge | null;
  readonly launcher: LauncherRefusal | null;

  constructor(
    status: number,
    code: string,
    detail: string | null = null,
    stepUp: StepUpChallenge | null = null,
    launcher: LauncherRefusal | null = null,
  ) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.stepUp = stepUp;
    this.launcher = launcher;
  }
}

export interface ClientHooks {
  /** Run a passkey assertion for this action; resolve the credential JSON, or null if declined or failed. */
  stepUp?: (challenge: StepUpChallenge) => Promise<unknown | null>;
  /** The server said 401: the session is gone. */
  onUnauthenticated?: () => void;
}

export interface RequestOptions {
  json?: unknown;
  body?: Blob | ArrayBuffer | Uint8Array;
  contentType?: string;
  query?: Record<string, string | number | readonly string[] | undefined>;
  signal?: AbortSignal;
  /** Do not trigger step-up or the unauthenticated hook (used by the auth calls themselves). */
  raw?: boolean;
  /** The assertion for this request's step-up (set by the client on its one retry). */
  stepUpCredential?: unknown;
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export class ApiClient {
  hooks: ClientHooks;
  private readonly fetchImpl: FetchLike;
  private stepUpQueue: Promise<unknown> = Promise.resolve();

  constructor(hooks: ClientHooks = {}, fetchImpl?: FetchLike) {
    this.hooks = hooks;
    this.fetchImpl = fetchImpl ?? ((input, init) => fetch(input, init));
  }

  async request<T>(method: string, path: string, options: RequestOptions = {}): Promise<T> {
    try {
      return await this.send<T>(method, path, options);
    } catch (error) {
      if (
        !options.raw &&
        error instanceof ApiError &&
        error.status === 403 &&
        error.code === "step_up_required" &&
        error.stepUp &&
        this.hooks.stepUp
      ) {
        const credential = await this.runStepUp(error.stepUp);
        if (credential) return this.send<T>(method, path, { ...options, stepUpCredential: credential });
        throw new ApiError(403, "step_up_declined", "passkey confirmation was cancelled or failed");
      }
      throw error;
    }
  }

  get<T>(path: string, query?: RequestOptions["query"], signal?: AbortSignal): Promise<T> {
    return this.request<T>("GET", path, { query, signal });
  }

  post<T>(path: string, json?: unknown): Promise<T> {
    return this.request<T>("POST", path, json === undefined ? {} : { json });
  }

  private runStepUp(challenge: StepUpChallenge): Promise<unknown | null> {
    // One prompt at a time; every action gets its own assertion (it is bound to that action).
    const handler = this.hooks.stepUp;
    const run = this.stepUpQueue.then(() => (handler ? handler(challenge) : null)).catch(() => null);
    this.stepUpQueue = run.catch(() => undefined);
    return run;
  }

  private async send<T>(method: string, path: string, options: RequestOptions): Promise<T> {
    const headers: Record<string, string> = { [CSRF_HEADER]: "1", Accept: "application/json" };
    const init: RequestInit = { method, headers, credentials: "same-origin", cache: "no-store" };
    if (options.signal) init.signal = options.signal;
    if (options.stepUpCredential !== undefined) headers[STEP_UP_HEADER] = encodeJsonB64url(options.stepUpCredential);
    if (options.json !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.json);
    } else if (options.body !== undefined) {
      headers["Content-Type"] = options.contentType ?? "application/octet-stream";
      init.body = options.body as BodyInit;
    }
    const response = await this.fetchImpl(buildUrl(path, options.query), init);
    const text = await response.text();
    let data: unknown = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!response.ok) {
      const body = (data && typeof data === "object" ? data : {}) as {
        error?: unknown;
        detail?: unknown;
        step_up?: unknown;
        launcher?: unknown;
      };
      const code = typeof body.error === "string" ? body.error : `http_${response.status}`;
      const detail = typeof body.detail === "string" ? body.detail : null;
      if (response.status === 401 && !options.raw) this.hooks.onUnauthenticated?.();
      throw new ApiError(response.status, code, detail, parseStepUp(body.step_up), parseLauncher(body.launcher));
    }
    return data as T;
  }
}

function parseLauncher(value: unknown): LauncherRefusal | null {
  if (!value || typeof value !== "object") return null;
  const { reason, message } = value as { reason?: unknown; message?: unknown };
  return typeof reason === "string" && typeof message === "string" ? { reason, message } : null;
}

function parseStepUp(value: unknown): StepUpChallenge | null {
  if (!value || typeof value !== "object") return null;
  const { action, options } = value as { action?: unknown; options?: unknown };
  if (typeof action !== "string" || !options || typeof options !== "object") return null;
  return { action, options: options as Record<string, unknown> };
}

/** base64url (no padding) of the UTF-8 JSON of *value*: the `X-Histarium-Step-Up` header value. */
export function encodeJsonB64url(value: unknown): string {
  let text = "";
  for (const byte of new TextEncoder().encode(JSON.stringify(value))) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function buildUrl(path: string, query?: RequestOptions["query"]): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (Array.isArray(value)) for (const item of value) params.append(key, item); // a repeatable parameter
    else if (value !== undefined) params.set(key, String(value));
  }
  const text = params.toString();
  return text ? `${path}?${text}` : path;
}

/** A path segment from API data (sandbox names and session ids are slugs/opaque ids; encode regardless). */
export const seg = encodeURIComponent;
