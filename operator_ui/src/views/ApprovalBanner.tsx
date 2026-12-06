import type { ApprovalRequest } from "../api/types";
import { formatCountdown, remainingSeconds, shortId } from "../ui/format";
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
