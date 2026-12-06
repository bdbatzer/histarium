import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import type { SignInStart } from "../api/types";
import { Dialog } from "../ui/Dialog";
import { useApp, useController } from "../ui/context";
import { problemText, problemTitle, providerLabel } from "../ui/provider";

/** Anthropic and Google: sign in on the provider's page, then paste the code it shows (Google: or the page's whole
 * address). Keyed by the flow (a fresh field each time). */
function PasteForm({ flow, name, actions }: { flow: SignInStart; name: string; actions: ComponentChildren }) {
  const controller = useController();
  const submitting = useApp((s) => Boolean(s.busy[`sign-in-code:${flow.flow_id}`]));
  const [code, setCode] = useState("");
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (code.trim()) void controller.submitSignInCode(code.trim());
      }}
    >
      <p>
        1. Open{" "}
        <a href={flow.url} target="_blank" rel="noopener noreferrer">
          {name}'s sign-in page
        </a>{" "}
        and sign in with the account the control plane should use.
      </p>
      <label class="field">
        <span>{flow.provider === "google" ? "2. Paste the code the page shows, or the page's whole address" : "2. Paste the code the page shows"}</span>
        <input type="text" autocomplete="off" spellcheck={false} value={code} onInput={(e) => setCode(e.currentTarget.value)} autofocus />
      </label>
      <div class="modal-actions">
        {actions}
        <button type="submit" class="btn primary" disabled={submitting || !code.trim()}>
          {submitting ? "Signing in…" : "Sign in"}
        </button>
      </div>
    </form>
  );
}

/**
 * The provider dialog (`ui/provider.ts`): opened by "New session" when the harness's provider is not ok, or by a
 * session's credential notice. Unreachable: says why, nothing else. An API key refused: replace it on the server.
 * Needs sign-in: "Sign in" (the server asks for a passkey first), then the device code to enter (OpenAI) or the
 * page to sign in on and the code to paste back (Anthropic, Google). The credential stays in the control plane.
 */
export function ProviderDialog() {
  const controller = useController();
  const dialog = useApp((s) => s.provider);
  const starting = useApp((s) => Boolean(s.provider && s.busy[`sign-in:${s.provider.provider}`]));
  if (!dialog) return null;
  const name = providerLabel(dialog.provider);
  const close = () => controller.closeProviderDialog();
  const closeButton = (
    <button type="button" class="btn" onClick={close}>
      {dialog.stage === "signing_in" ? "Cancel" : "Close"}
    </button>
  );

  if (dialog.stage === "checking" || !dialog.status) {
    return (
      <Dialog title={`Checking ${name}`} onClose={close}>
        <p role="status">Asking the control plane whether {name} works…</p>
        <div class="modal-actions">{closeButton}</div>
      </Dialog>
    );
  }

  const flow = dialog.flow;
  if (dialog.stage === "signing_in" && flow) {
    return (
      <Dialog title={`Sign in to ${name}`} onClose={close}>
        {flow.kind === "device_code" ? (
          <>
            <p>
              Open{" "}
              <a href={flow.url} target="_blank" rel="noopener noreferrer">
                {flow.url}
              </a>{" "}
              in a browser, sign in to the account the control plane should use and enter this one-time code:
            </p>
            <p class="signin-code" aria-label="One-time code">
              {flow.user_code}
            </p>
            <p class="muted" role="status">
              Waiting for you to finish on {name}'s page…
            </p>
            <div class="modal-actions">{closeButton}</div>
          </>
        ) : (
          <PasteForm key={flow.flow_id} flow={flow} name={name} actions={closeButton} />
        )}
      </Dialog>
    );
  }

  const status = dialog.status;
  const canSignIn = status.state === "needs_sign_in" && status.sign_in !== null;
  return (
    <Dialog title={problemTitle(status)} onClose={close} danger={status.state === "unreachable"}>
      <p>{problemText(status, dialog.then !== null)}</p>
      {dialog.error && (
        <p class="alert" role="alert">
          {dialog.error}
        </p>
      )}
      <div class="modal-actions">
        {closeButton}
        {canSignIn && (
          <button type="button" class="btn primary" disabled={starting} onClick={() => void controller.startSignIn()} autofocus>
            {starting ? "Starting…" : dialog.error ? "Try again" : `Sign in to ${name}`}
          </button>
        )}
      </div>
    </Dialog>
  );
}
