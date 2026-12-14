import type { ApiClient } from "./client";
import { seg } from "./client";
import type {
  ApprovalDecisionResult,
  ApprovalRequest,
  AttachmentUploadResult,
  AgentList,
  Harness,
  ModelProvider,
  NotificationStatus,
  OperatorStatus,
  ProviderStatus,
  ProjectList,
  PushSubscriptionBody,
  RunCommitList,
  RunFileHistory,
  RunBlob,
  RunFileList,
  RunGraph,
  RunList,
  SandboxSummary,
  SecurityEventPage,
  SessionView,
  SignInProgress,
  SignInStart,
  StopResult,
  TimelinePage,
  VersionDiff,
} from "./types";

/** Typed wrappers over the routes in control_plane/src/operator_app/routes.py (and provider_routes.py). */
export function endpoints(client: ApiClient) {
  const sb = (name: string) => `/api/sandboxes/${seg(name)}`;
  const provider = (name: ModelProvider) => `/api/providers/${seg(name)}`;
  const run = (name: string, runId: string) => `${sb(name)}/runs/${seg(runId)}`;
  return {
    status: () => client.request<OperatorStatus>("GET", "/api/auth/status", { raw: true }),
    logout: () => client.request<null>("POST", "/api/auth/logout", { raw: true }),
    projects: () => client.get<ProjectList>("/api/projects"),
    sandbox: (name: string) => client.get<SandboxSummary>(sb(name)),
    start: (name: string) => client.post<SandboxSummary>(`${sb(name)}/start`),
    stop: (name: string) => client.post<StopResult>(`${sb(name)}/stop`),
    securityStop: (name: string) => client.post<StopResult>(`${sb(name)}/security-stop`),
    /** Resume a frozen sandbox: the server asks for a passkey (naming what froze it), thaws, then restores access. */
    resume: (name: string) => client.post<SandboxSummary>(`${sb(name)}/resume`),
    /** Continue a run held at its budget: one more budget from what it has used (the server asks for a passkey). */
    continueBudget: (name: string) => client.post<SandboxSummary>(`${sb(name)}/budget/continue`),
    openSession: (name: string, harness: Harness, cols: number, rows: number) =>
      client.post<SessionView>(`${sb(name)}/sessions`, { harness, cols, rows }),
    /** Can a new session of this provider's harness work now? (cached 30 s by the control plane) */
    providerStatus: (name: ModelProvider) => client.get<ProviderStatus>(`${provider(name)}/status`),
    /** Starts the provider's sign-in inside the control plane; the server asks for a passkey first. */
    startSignIn: (name: ModelProvider) => client.post<SignInStart>(`${provider(name)}/sign-in`),
    signInProgress: (name: ModelProvider, flowId: string) =>
      client.get<SignInProgress>(`${provider(name)}/sign-in/${seg(flowId)}`),
    submitSignInCode: (name: ModelProvider, flowId: string, code: string) =>
      client.post<SignInProgress>(`${provider(name)}/sign-in/${seg(flowId)}/code`, { code }),
    interrupt: (name: string, id: string) => client.post<unknown>(`${sb(name)}/sessions/${seg(id)}/interrupt`),
    stopSession: (name: string, id: string) => client.post<SessionView>(`${sb(name)}/sessions/${seg(id)}/stop`),
    approvals: () => client.get<ApprovalRequest[]>("/api/approvals"),
    decide: (request: ApprovalRequest, verdict: "approve" | "deny") =>
      client.post<ApprovalDecisionResult>(`/api/approvals/${seg(request.request_id)}/decision`, {
        request_id: request.request_id,
        sandbox: request.sandbox,
        session_id: request.session_id,
        operation_digest: request.operation_digest,
        verdict,
      }),
    events: (query: { before?: number; limit?: number; sandbox?: string }) =>
      client.get<SecurityEventPage>("/api/events", query),
    runs: (name: string) => client.get<RunList>(`${sb(name)}/runs`),
    agents: (name: string, runId: string) => client.get<AgentList>(`${run(name, runId)}/agents`),
    /** Files changed in the run up to `at` (an ISO time; omitted: everything recorded so far). */
    runFiles: (name: string, runId: string, at: string | null) =>
      client.get<RunFileList>(`${run(name, runId)}/files`, at ? { at } : {}),
    fileHistory: (name: string, runId: string, path: string, at: string | null) =>
      client.get<RunFileHistory>(`${run(name, runId)}/files/history`, at ? { path, at } : { path }),
    runCommits: (name: string, runId: string, at: string | null) =>
      client.get<RunCommitList>(`${run(name, runId)}/commits`, at ? { at } : {}),
    /** The agent graph at `at` (an ISO time; omitted: now). */
    runGraph: (name: string, runId: string, at: string | null) =>
      client.get<RunGraph>(`${run(name, runId)}/graph`, at ? { at } : {}),
    /** One page of an agent's entries of the given kinds after a sequence number, oldest first. */
    agentEntries: (name: string, runId: string, agent: string, kinds: readonly string[], after: number) =>
      client.get<TimelinePage>(`${run(name, runId)}/entries`, { agent, kind: kinds, after, limit: 1000 }),
    /** Stored content by hash (a tool result in full). */
    blob: (name: string, runId: string, hash: string) => client.get<RunBlob>(`${run(name, runId)}/blobs/${seg(hash)}`),
    /** Diff of two stored versions (an empty side is an absent file). */
    versionDiff: (name: string, runId: string, oldHash: string | null, newHash: string | null) =>
      client.get<VersionDiff>(`${run(name, runId)}/diff`, { old: oldHash ?? "", new: newHash ?? "" }),
    /** Deleting a past run cannot be undone: the server asks for a passkey bound to this run. */
    deleteRun: (name: string, runId: string) =>
      client.request<{ sandbox: string; run_id: string }>("DELETE", `${sb(name)}/runs/${seg(runId)}`),
    /** Web Push (notification_routes.py): status, this browser's subscription, a test notice to this passkey. */
    notifications: () => client.get<NotificationStatus>("/api/notifications"),
    subscribePush: (body: PushSubscriptionBody) =>
      client.request<null>("PUT", "/api/notifications/subscription", { json: body }),
    unsubscribePush: (endpoint: string) =>
      client.request<null>("DELETE", "/api/notifications/subscription", { json: { endpoint } }),
    testPush: () => client.post<null>("/api/notifications/test"),
    upload: (name: string, file: File) =>
      client.request<AttachmentUploadResult>("POST", `${sb(name)}/attachments`, {
        body: file,
        contentType: "application/octet-stream",
        query: { filename: file.name },
      }),
  };
}

export type Api = ReturnType<typeof endpoints>;
