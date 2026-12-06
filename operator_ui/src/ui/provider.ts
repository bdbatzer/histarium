// Provider sign-in helpers: which provider a harness uses, the dialog's stages and the session notice text.
// Pure functions (unit-tested in tests/provider.test.ts). The control plane holds every credential: nothing here
// ever sees one.
import type { CredentialNotice, Harness, ModelProvider, ProviderStatus, SignInProgress, SignInStart } from "../api/types";

/** Kept in sync with shared_data/definitions.py (PROVIDER_BY_HARNESS). */
export const PROVIDER_BY_HARNESS: Record<Harness, ModelProvider> = {
  "claude-code": "anthropic",
  codex: "openai",
  antigravity: "google",
};

const LABELS: Record<ModelProvider, string> = { anthropic: "Anthropic", openai: "OpenAI", google: "Google" };

export const providerLabel = (provider: ModelProvider): string => LABELS[provider];

/** The session to open once the provider works (the "New session" that started the check). */
export interface PendingSession {
  sandbox: string;
  harness: Harness;
}

export type ProviderStage = "checking" | "problem" | "signing_in";

/** The provider dialog: opened by "New session" when the provider is not ok, or by a session's notice. */
export interface ProviderDialog {
  provider: ModelProvider;
  then: PendingSession | null;
  stage: ProviderStage;
  status: ProviderStatus | null;
  flow: SignInStart | null;
  progress: SignInProgress | null;
  /** A failed sign-in (shown in the problem stage with "Try again"). */
  error: string | null;
}

export const checkingDialog = (provider: ModelProvider, then: PendingSession | null): ProviderDialog => ({
  provider,
  then,
  stage: "checking",
  status: null,
  flow: null,
  progress: null,
  error: null,
});

/** The dialog's title for a status that is not ok. */
export function problemTitle(status: ProviderStatus): string {
  const name = providerLabel(status.provider);
  if (status.state === "unreachable") return `${name} can't be reached`;
  if (status.credential === "api_key") return `${name} API key refused`;
  return `Sign in to ${name}`;
}

/** What the dialog says about a status that is not ok (the reason comes from the control plane). */
export function problemText(status: ProviderStatus, startingSession: boolean): string {
  const name = providerLabel(status.provider);
  const reason = status.reason ? ` (${status.reason})` : "";
  const notStarted = startingSession ? " The session was not started." : "";
  if (status.state === "unreachable") {
    return `The control plane cannot reach ${name}${reason}.${notStarted} This is a network or provider problem, not a security event; try again later.`;
  }
  if (status.credential === "api_key") {
    return `${name} refused the API key installed on the server${reason}.${notStarted} Replace it in /etc/histarium/credentials on the server and restart the control plane.`;
  }
  return `The control plane needs to sign in to ${name}${reason}. The sign-in runs inside the control plane after a passkey confirmation; the credential never reaches this browser or a sandbox.`;
}

/** The notice for a harness's provider, if the provider refused the control plane's credential. */
export function noticeFor(notices: CredentialNotice[], harness: Harness): CredentialNotice | undefined {
  const provider = PROVIDER_BY_HARNESS[harness];
  return notices.find((n) => n.provider === provider);
}

export function noticeText(notice: CredentialNotice): string {
  const name = providerLabel(notice.provider);
  return notice.credential === "api_key"
    ? `${name} refused the API key: replace it on the server`
    : `${name} sign-in expired: sign in again`;
}

/** How often the dialog asks whether a device-code sign-in has finished. */
export const SIGN_IN_POLL_MS = 2000;
