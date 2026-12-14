import type { ApprovalRequest, SandboxSummary } from "../api/types";
import { formatCountdown, formatTime, remainingSeconds, shortId, usageText } from "../ui/format";
import { useApp, useController } from "../ui/context";
import { useNow } from "../ui/now";

/** One pending exit-point operation: the exact text that would leave the sandbox, and Approve once / Deny. */
function Approval({ request }: { request: ApprovalRequest }) {
  const controller = useController();
  const busy = useApp((s) => Boolean(s.busy[`approval:${request.request_id}`]));
  const note = useApp((s) => s.approvalNote[request.request_id]);
  const now = useNow(1000);
  const left = remainingSeconds(request.expires_at, now);
  const op = request.operation;
  return (
    <section class="approval" aria-label={`Approval needed for ${request.sandbox}`}>
      <div class="approval-head">
        <strong>APPROVAL NEEDED</strong>
        <span>
          {request.sandbox} / session {shortId(request.session_id)}
        </span>
        <span class="approval-time">{left > 0 ? `expires in ${formatCountdown(left)}` : "expired"}</span>
      </div>
      {op.kind === "egress" ? (
        <p class="approval-op">
          The sandbox wants to connect to <code>{op.host}:{op.port}</code>
        </p>
      ) : (
        <>
          <p class="approval-op">
            The sandbox wants to send this question to <code>{op.provider}</code> model <code>{op.model}</code>:
          </p>
          <pre class="approval-text" tabIndex={0} aria-label="Exact question to be sent">
            {op.question}
          </pre>
        </>
      )}
      <p class="approval-digest">
        Digest <code>{request.operation_digest.slice(0, 16)}</code>. Approval permits this one request only.
      </p>
      {note && <p class="approval-note" role="status">{note}</p>}
      <div class="approval-actions">
        <button type="button" class="btn approve" disabled={busy || left === 0} onClick={() => void controller.decide(request, "approve")}>
          Approve once
        </button>
        <button type="button" class="btn deny" disabled={busy} onClick={() => void controller.decide(request, "deny")}>
          Deny
        </button>
      </div>
    </section>
  );
}

export function ApprovalBanners() {
  const approvals = useApp((s) => s.approvals);
  const pending = approvals.filter((a) => a.state === "pending");
  if (pending.length === 0) return null;
  return (
    <div class="approvals" role="region" aria-label="Pending approvals" aria-live="assertive">
      {pending.map((request) => (
        <Approval key={request.request_id} request={request} />
      ))}
    </div>
  );
}

/** A run held at its budget: the proxy holds its next model request until the operator continues it (passkey). */
function Budget({ sandbox }: { sandbox: SandboxSummary }) {
  const controller = useController();
  const busy = useApp((s) => Boolean(s.busy[`budget:${sandbox.name}`]));
  const usage = sandbox.usage!;
  return (
    <section class="approval" aria-label={`Budget reached for ${sandbox.name}`}>
      <div class="approval-head">
        <strong>BUDGET REACHED</strong>
        <span>{sandbox.name}</span>
        <span class="approval-time">since {formatTime(usage.reached_at)}</span>
      </div>
      <p class="approval-op">This run has used {usageText(usage)}. Its next model request waits until you continue.</p>
      <p class="approval-digest">
        Continue allows one more budget from what it has used. A harness that waited too long may need its turn sent
        again.
      </p>
      <div class="approval-actions">
        <button type="button" class="btn approve" disabled={busy} onClick={() => void controller.continueBudget(sandbox.name)}>
          Continue
        </button>
      </div>
    </section>
  );
}

export function BudgetBanners() {
  const held = useApp((s) => s.sandboxes.filter((b) => b.usage?.reached_at));
  if (held.length === 0) return null;
  return (
    <div class="approvals" role="region" aria-label="Budgets reached" aria-live="assertive">
      {held.map((sandbox) => (
        <Budget key={sandbox.name} sandbox={sandbox} />
      ))}
    </div>
  );
}
