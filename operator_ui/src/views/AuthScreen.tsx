import { useState } from "preact/hooks";
import { passkeysAvailable } from "../api/webauthn";
import { useApp, useController } from "../ui/context";

/** First-device enrollment (one-time code) and passkey sign-in. */
export function AuthScreen() {
  const controller = useController();
  const phase = useApp((s) => s.phase);
  const error = useApp((s) => s.authError);
  const status = useApp((s) => s.status);
  const [code, setCode] = useState("");
  const [label, setLabel] = useState("My device");
  const [working, setWorking] = useState(false);
  const supported = passkeysAvailable();

  const wrap = async (work: () => Promise<void>) => {
    setWorking(true);
    try {
      await work();
    } finally {
      setWorking(false);
    }
  };

  return (
    <main class="auth" id="main">
      <h1 class="wordmark">HISTARIUM</h1>
      <p class="muted">Operator console for sandboxed coding agents.</p>

      {!supported && (
        <p class="alert" role="alert">
          Passkeys need a secure context. Open <code>http://localhost:8090</code> (not 127.0.0.1) or the HTTPS address.
        </p>
      )}
      {error && (
        <p class="alert" role="alert">
          {error}
        </p>
      )}

      {phase === "login" && (
        <section class="auth-card" aria-labelledby="signin-title">
          <h2 id="signin-title">Sign in</h2>
          <button
            type="button"
            class="btn primary big"
            disabled={!supported || working}
            onClick={() => wrap(() => controller.signIn())}
          >
            {working ? "Waiting for passkey…" : "Sign in with passkey"}
          </button>
          <p>
            <button type="button" class="btn link" onClick={() => controller.showEnroll()}>
              Add this device with an enrollment code
            </button>
          </p>
        </section>
      )}

      {phase === "enroll" && (
        <section class="auth-card" aria-labelledby="enroll-title">
          <h2 id="enroll-title">{status?.enrolled ? "Add this device" : "Set up the first device"}</h2>
          <p>
            On the server run <code>python3 -m deploy enroll</code>. It prints a one-time code that is valid for ten
            minutes and works once.
          </p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void wrap(() => controller.enroll(code, label));
            }}
          >
            <label class="field">
              <span>Enrollment code</span>
              <input
                value={code}
                onInput={(e) => setCode(e.currentTarget.value)}
                autocomplete="off"
                autocapitalize="off"
                spellcheck={false}
                required
                class="mono"
              />
            </label>
            <label class="field">
              <span>Device name</span>
              <input value={label} onInput={(e) => setLabel(e.currentTarget.value)} maxLength={64} required />
            </label>
            <button type="submit" class="btn primary big" disabled={!supported || working || !code.trim()}>
              {working ? "Waiting for passkey…" : "Create passkey"}
            </button>
          </form>
          {status?.enrolled && (
            <p>
              <button type="button" class="btn link" onClick={() => controller.showLogin()}>
                Back to sign in
              </button>
            </p>
          )}
        </section>
      )}
    </main>
  );
}
