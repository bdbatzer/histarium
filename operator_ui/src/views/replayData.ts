import { useEffect, useRef, useState } from "preact/hooks";
import type { AgentView } from "../api/types";
import { describeError } from "../state/controller";
import { useApp, useController } from "../ui/context";
import { CONVERSATION_KINDS, type ConversationEntry } from "../ui/graph";
import { queryTime } from "../ui/player";
import { atTimeLoader, ms, type AtTimeLoader, type Window } from "../ui/replay";

/**
 * Data "at the player's time" (`atTimeLoader` in `ui/replay.ts`): fetched only when the shown answer stops being
 * current (its Window), so playing or dragging within one interval between changes fetches nothing and a long run is
 * never loaded whole; dragging across changes updates the view continuously (at most one request per 100 ms, the
 * latest time wins). While following the live run the query is "now" (no time), and the run's live stream says when an
 * entry of one of `kinds` arrived, which makes the answer stale.
 */
export function useAtPlayerTime<T>(
  key: string,
  load: (at: string | null) => Promise<T>,
  windowOf: (data: T) => Window,
  kinds: readonly string[],
): { data: T | null; error: string | null } {
  const controller = useController();
  const at = useApp((s) => (s.player ? queryTime(s.player) : null));
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loader = useRef<AtTimeLoader | null>(null);
  const atRef = useRef(at);
  atRef.current = at;
  const loadRef = useRef(load);
  loadRef.current = load;
  const windowRef = useRef(windowOf);
  windowRef.current = windowOf;

  useEffect(() => {
    setData(null);
    setError(null);
    const current = atTimeLoader<T>({
      load: (t) => loadRef.current(t === null ? null : new Date(t).toISOString()),
      windowOf: (result) => windowRef.current(result),
      show: (result) => {
        setData(result);
        setError(null);
      },
      fail: (e) => setError(describeError(e)),
    });
    loader.current = current;
    current.want(atRef.current);
    const off = controller.onRunEntry((entry) => {
      const when = ms(entry.at);
      if (kinds.includes(entry.kind) && when !== null) current.entry(when);
    });
    return () => {
      off();
      current.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [controller, key]);

  useEffect(() => loader.current?.want(at), [at]);

  return { data, error };
}

/**
 * One agent's conversation (messages, tool calls, tool results), all of it, oldest first, plus what the live run's
 * stream adds for it; the caller cuts it at the player's time (`entriesUpTo`). Loaded when the agent is selected.
 */
export function useAgentEntries(sandbox: string, runId: string, agentId: string | null): {
  entries: ConversationEntry[];
  loaded: boolean;
  error: string | null;
} {
  const controller = useController();
  const [state, setState] = useState<{ entries: ConversationEntry[]; loaded: boolean; error: string | null }>({
    entries: [], loaded: false, error: null,
  });
  useEffect(() => {
    setState({ entries: [], loaded: false, error: null });
    if (!agentId) return;
    let cancelled = false;
    let loading = true;
    const early: ConversationEntry[] = []; // stream entries that arrive while the pages load (duplicates dropped later)
    const kinds: readonly string[] = CONVERSATION_KINDS;
    const off = controller.onRunEntry((entry) => {
      if (entry.agent_id !== agentId || !kinds.includes(entry.kind)) return;
      const e = entry as ConversationEntry;
      if (loading) early.push(e);
      else setState((s) => ({ ...s, entries: [...s.entries, e] }));
    });
    const load = async () => {
      const all: ConversationEntry[] = [];
      let after = 0;
      for (;;) {
        const page = await controller.api.agentEntries(sandbox, runId, agentId, CONVERSATION_KINDS, after);
        all.push(...(page.entries as ConversationEntry[]));
        const last = page.entries[page.entries.length - 1];
        if (!page.has_more || !last) return all;
        after = last.seq;
      }
    };
    load().then(
      (all) => {
        if (cancelled) return;
        loading = false;
        setState({ entries: [...all, ...early], loaded: true, error: null });
      },
      (e) => {
        if (cancelled) return;
        loading = false;
        setState({ entries: early, loaded: true, error: describeError(e) });
      },
    );
    return () => {
      cancelled = true;
      off();
    };
  }, [controller, sandbox, runId, agentId]);
  return state;
}

/** The run's agents by id, loaded once and again when the live stream reports a new one. */
export function useAgents(sandbox: string, runId: string): Map<string, AgentView> {
  const controller = useController();
  const [agents, setAgents] = useState<Map<string, AgentView>>(new Map());
  useEffect(() => {
    let cancelled = false;
    const load = () =>
      controller.api.agents(sandbox, runId).then(
        (list) => !cancelled && setAgents(new Map(list.agents.map((a) => [a.agent_id, a]))),
        () => undefined, // labels fall back to "unknown agent"
      );
    void load();
    const off = controller.onRunEntry((entry) => {
      if (entry.kind === "agent_started") void load();
    });
    return () => {
      cancelled = true;
      off();
    };
  }, [controller, sandbox, runId]);
  return agents;
}
