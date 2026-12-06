import type { FreezeCause, OutcomeRequest, SandboxState, SandboxSummary, Suspension } from "../api/types";

// The sandbox header has two fixed icon-button slots on its right, so its buttons never move:
//   lifecycle: Start when there is no container (absent or stopped), Shut down otherwise (running, frozen, unknown);
//   security:  Emergency freeze normally, Resume while the sandbox is frozen (its access suspended).
// What each button does is in the Guide; a short hint under the header says what the operator has to decide while
// the sandbox is frozen or cut off and while a freeze or shut down is not confirmed. The hint says only what the
// launcher reported: "Frozen" only when it observed the container frozen. A frozen sandbox shows, as visible text,
// how long until Histarium shuts it down (its definition's freeze timeout).

export type SlotAction = "start" | "stop" | "freeze" | "resume";

export interface SlotButton {
  action: SlotAction;
  /** The accessible name (the buttons show only an icon). */
  label: string;
  icon: "power" | "pause" | "play";
  variant: "primary" | "stop" | "plain";
  disabled: boolean;
  title: string;
}

export interface HeaderSlots {
  lifecycle: SlotButton;
  security: SlotButton;
  /** Shown in the header only when needed (frozen, cut off, or a request not confirmed); null otherwise. */
  hint: string | null;
}

export const hasContainer = (state: SandboxState): boolean => state !== "absent" && state !== "stopped";

/** What froze the sandbox, every cause oldest first, in Histarium's words (rule names come from the host's sandbox.yaml). */
export function freezeCauseText(suspension: Suspension): string {
  return suspension.causes.map(causeText).join(", then ");
}

function causeText(cause: FreezeCause): string {
  const rules = cause.rules.length ? `secret rule ${cause.rules.join(", ")}` : "";
  switch (cause.trigger) {
    case "operator":
      return "Emergency freeze";
    case "secret_rule":
      return rules;
    case "credential":
      return `one of Histarium's own credentials in a request${rules ? `, and ${rules}` : ""}`;
    case "unknown_rule":
      return `a rule this sandbox's definition does not have${rules ? `, and ${rules}` : ""}`;
  }
}

/** "shut down in 1 h 05 min", "in 4 min", "in under a minute", or "shutting down" once the deadline passed. */
export function freezeCountdown(suspension: Suspension, now: number): string {
  const left = new Date(suspension.shutdown_at).getTime() - now;
  if (Number.isNaN(left)) return "";
  if (left <= 0) return "shutting down";
  const minutes = Math.ceil(left / 60_000);
  if (left < 60_000) return "shut down in under a minute";
  if (minutes < 60) return `shut down in ${minutes} min`;
  return `shut down in ${Math.floor(minutes / 60)} h ${String(minutes % 60).padStart(2, "0")} min`;
}

const clock = (iso: string): string => {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
};

/** `busy(kind)` tells whether that action is under way for this sandbox. */
export function headerSlots(sandbox: SandboxSummary, busy: (kind: SlotAction) => boolean): HeaderSlots {
  const suspended = sandbox.access === "suspended";
  const cutOff = sandbox.access === "cut_off";
  const container = hasContainer(sandbox.state);
  const lifecycle: SlotButton = container
    ? {
        action: "stop",
        icon: "power",
        label: busy("stop") ? "Shutting down…" : "Shut down",
        variant: suspended || cutOff ? "stop" : "plain",
        disabled: busy("stop"),
        title: suspended
          ? "Destroys the frozen container (files and conversations are kept) and revokes its sessions for good; needs a passkey confirmation. The sandbox stays cut off."
          : cutOff
            ? "Destroys the frozen container (files and conversations are kept); needs a passkey confirmation. The sandbox stays cut off."
            : "Ends the sessions and removes the container; files and conversations are kept.",
      }
    : {
        action: "start",
        icon: "power",
        label: busy("start") ? "Starting…" : "Start",
        variant: "primary",
        disabled: busy("start"),
        title: cutOff
          ? "Starts the sandbox again after a security stop; needs a passkey confirmation (earlier tokens stay revoked)"
          : "Creates the container; files and Claude Code's conversations from earlier starts are kept.",
      };
  const unconfirmed = sandbox.outcome_request !== null;
  const resumable = sandbox.state === "frozen" || sandbox.state === "running";
  const security: SlotButton = suspended
    ? {
        action: "resume",
        icon: "play",
        label: busy("resume") ? "Resuming…" : "Resume",
        variant: "plain",
        disabled: busy("resume") || unconfirmed || !resumable, // the server refuses it too; the hint says why, inline
        title: unconfirmed
          ? "Unavailable until the launcher confirms the freeze; Shut down is the way out"
          : "Continues the same processes and sessions; needs a passkey confirmation",
      }
    : {
        action: "freeze",
        icon: "pause",
        label: "Emergency freeze",
        variant: "stop",
        disabled: busy("freeze"),
        title: "Suspends all access first, then freezes everything for inspection; afterwards resume it or shut it down.",
      };
  return { lifecycle, security, hint: headerHint(sandbox) };
}

/** Why a request is not confirmed, from the launcher's last answer only. */
export function notConfirmedReason(request: OutcomeRequest): string {
  if (request.attempted_at === null) return "waiting for the launcher's answer";
  if (!request.launcher_reached) return "the launcher could not be reached";
  const seen = `the launcher reports it ${request.observed_state ?? "unknown"}`;
  return request.message ? `${seen} (${request.message})` : seen;
}

export function headerHint(sandbox: SandboxSummary): string | null {
  const suspension = sandbox.suspension;
  const cutOff = sandbox.access === "cut_off";
  const request = sandbox.outcome_request;
  const deadline = suspension ? ` Histarium shuts it down at ${clock(suspension.shutdown_at)} unless it is resumed.` : "";
  if (request) {
    const what = request.outcome === "frozen" ? "Freeze" : "Shut down";
    const run = request.outcome === "stopped" ? " The run stays open and recording." : "";
    const resume = suspension
      ? " Its sessions are suspended; Resume is unavailable until the freeze is confirmed, so Shut down is the way out."
      : cutOff
        ? " Access is cut off."
        : "";
    return `${what} requested, not confirmed: ${notConfirmedReason(request)}. Histarium keeps asking.${run}${resume}${deadline}`;
  }
  if (suspension) {
    const cause = `${freezeCauseText(suspension)}, ${clock(suspension.frozen_at)}`;
    if (sandbox.state === "frozen") {
      return `Frozen (${cause}); its sessions are suspended. Resume continues the same processes; Shut down destroys the container.${deadline}`;
    }
    return `Suspended (${cause}); the launcher reports the sandbox ${sandbox.state}, not frozen. Resume or Shut down.${deadline}`;
  }
  if (!cutOff) return null;
  if (!hasContainer(sandbox.state)) return "Cut off after a security stop: Start asks for your passkey, and earlier tokens stay revoked.";
  return `Access is cut off; the launcher reports the sandbox ${sandbox.state}.`;
}
