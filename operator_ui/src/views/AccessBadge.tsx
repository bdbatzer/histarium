import type { SandboxSummary } from "../api/types";
import { freezeCountdown } from "../ui/header";
import { useNow } from "../ui/now";

/** Next to the state badge, as visible text: for a frozen sandbox how long until Histarium shuts it down (its freeze
 * timeout from sandbox.yaml), after a security stop "access cut off"; nothing while access is enabled. */
export function AccessBadge({ sandbox }: { sandbox: SandboxSummary }) {
  if (sandbox.suspension) return <FreezeCountdown sandbox={sandbox} />;
  if (sandbox.access === "cut_off") return <span class="badge cut">access cut off</span>;
  return null;
}

function FreezeCountdown({ sandbox }: { sandbox: SandboxSummary }) {
  const now = useNow(15_000);
  if (!sandbox.suspension) return null;
  return <span class="badge cut freeze-countdown">{freezeCountdown(sandbox.suspension, now)}</span>;
}
