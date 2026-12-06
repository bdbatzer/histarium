import { Dialog } from "../ui/Dialog";
import { useApp, useController } from "../ui/context";

/** Shown when the API answers `step_up_required`; the action is retried only after a successful assertion. */
export function StepUpDialog() {
  const controller = useController();
  const stepUp = useApp((s) => s.stepUp);
  if (!stepUp) return null;
  const working = stepUp.stage === "working";
  return (
    <Dialog title="Confirm with your passkey" onClose={() => controller.cancelStepUp()}>
      <p>
        <strong>{stepUp.action}</strong>
      </p>
      <p>This action needs a passkey confirmation for it alone. Confirm, and it will run right after.</p>
      {stepUp.error && (
        <p class="alert" role="alert">
          {stepUp.error}
        </p>
      )}
      <div class="modal-actions">
        <button type="button" class="btn" onClick={() => controller.cancelStepUp()} disabled={working}>
          Cancel
        </button>
        <button type="button" class="btn primary" onClick={() => void controller.confirmStepUp()} disabled={working} autofocus>
          {working ? "Waiting for passkey…" : "Confirm with passkey"}
        </button>
      </div>
    </Dialog>
  );
}

/** Emergency freeze: suspend all access, then freeze. Resume continues it; Shut down destroys the frozen container. */
export function SecurityStopDialog() {
  const controller = useController();
  const name = useApp((s) => s.securityStopFor);
  const busy = useApp((s) => Boolean(name && s.busy[`security-stop:${name}`]));
  const sandboxes = useApp((s) => s.sandboxes); // (a selector is read once: it must not close over name)
  const timeout = sandboxes.find((b) => b.name === name)?.policy.freeze_timeout_minutes;
  if (!name) return null;
  const close = () => controller.openSecurityStop(null);
  return (
    <Dialog title={`Emergency freeze ${name}`} onClose={close} danger>
      <p>
        This suspends the sandbox's credentials, approvals and network at the control plane first, then freezes the
        container. Nothing running inside it can continue until you resume it.
      </p>
      <p>
        Afterwards you can inspect it, resume it (the same processes and sessions continue; asks for your passkey) or
        shut it down (destroys the frozen container; files are kept). If you do neither within its freeze timeout
        ({timeout} min, set in its sandbox.yaml), Histarium shuts it down.
      </p>
      <div class="modal-actions">
        <button type="button" class="btn" onClick={close} disabled={busy}>
          Cancel
        </button>
        <button type="button" class="btn stop" disabled={busy} onClick={() => void controller.securityStop(name)}>
          {busy ? "Freezing…" : "Freeze now"}
        </button>
      </div>
    </Dialog>
  );
}
