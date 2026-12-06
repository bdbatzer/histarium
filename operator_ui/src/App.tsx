import { useApp } from "./ui/context";
import { AuthScreen } from "./views/AuthScreen";
import { Shell } from "./views/Shell";

export function App() {
  const phase = useApp((s) => s.phase);
  if (phase === "loading") {
    return (
      <main class="auth" id="main">
        <h1 class="wordmark">HISTARIUM</h1>
        <p role="status">Loading…</p>
      </main>
    );
  }
  return phase === "app" ? <Shell /> : <AuthScreen />;
}
