import { useController } from "../ui/context";
import { Dialog } from "../ui/Dialog";
import { PREFIX_LABEL } from "../terminal/prefix";

/** The Guide (the ❔ button at the bottom of the menu): what each part of the screen does. Static text only. */
export function Guide() {
  const controller = useController();
  const close = () => controller.setGuide(false);
  return (
    <Dialog title="Guide" wide onClose={close}>
      <div class="guide">
        <section>
          <h3>The header</h3>
          <p>
            One line per sandbox: its name and the run you are looking at. A run is everything from Start to Shut down.
            <strong> LIVE</strong> is the run happening now; <strong>REPLAY</strong> is a past run, read-only.
          </p>
          <ul>
            <li>
              <strong>⏻ Shut down</strong> ends the sessions and removes the container. Files and conversations are
              kept, and the run ends. Without a container the same button is <strong>Start</strong>.
            </li>
            <li>
              <strong>⏸ Emergency freeze</strong> (red) suspends all access first (every session's token is refused,
              every stream and connection closed), then freezes the container so nothing more runs and it can be
              inspected. Histarium freezes a sandbox the same way when one of its <code>stop_sandbox</code> secret rules
              matches, or when one of Histarium's own credentials shows up in a request.
            </li>
            <li>
              <strong>▶ Resume</strong> replaces it while the sandbox is frozen. It asks for your passkey, and the
              confirmation says what froze the sandbox and when. Histarium asks the launcher to unfreeze the container
              and, once the launcher confirms it runs, gives the sessions their access back: the same processes and
              sessions continue, and their terminals reconnect. While a freeze is requested but the launcher has not
              confirmed it, Resume is unavailable (the line under the header says why) and Shut down is the way out.
            </li>
            <li>
              A frozen sandbox shows how long until Histarium shuts it down: its <strong>freeze timeout</strong>, set in
              its <code>sandbox.yaml</code> (Details in the menu shows it). Not resumed by then, it is shut down as if
              you had confirmed Shut down. Shutting down a frozen sandbox destroys the container, ends its sessions
              for good and asks for your passkey. Afterwards the sandbox is <strong>cut off</strong>: the next{" "}
              <strong>Start</strong> asks for your passkey too, and is recorded as a start after a security stop.
            </li>
          </ul>
          <p>A past run shows no buttons there: nothing in a replay acts on the sandbox.</p>
        </section>
        <section>
          <h3>The tabs</h3>
          <ul>
            <li>
              <strong>Agent graph</strong>: the agents alive at the player's time, harness sessions on top and the
              subagents they started below them (inferred from the model traffic). The counts on each agent are what
              was credited to it by then. Click one for its timeline. <strong>Agents</strong> lists every agent so
              far, ended ones too; picking one jumps the player there. <strong>Fit</strong> shows the whole tree. In
              the live run, <strong>Open terminal</strong> in an agent's panel shows the terminal of its session.
            </li>
            <li>
              <strong>File changes</strong>: every file changed in the run up to the player's time, compared with the
              workspace when the run started, with its versions, the agent each edit is credited to (inferred from its
              edit and shell calls), and diffs. File names and contents come from the sandbox.
            </li>
            <li>
              <strong>Commits</strong> (informational): the commits Histarium saw appear in the workspace's git data up
              to the player's time. The time is when Histarium saw each one; the author, the claimed date and the message
              were written inside the sandbox, so they are untrusted. File changes shows what changed.
            </li>
            <li>
              <strong>Terminals</strong> (live run only): the session list on the left (+ New session, one row per
              open session with its last prompt and status) and one terminal. <strong>Interrupt</strong> stops the
              harness's current turn, <strong>Attach</strong> uploads a file and types its path,{" "}
              <strong>Close</strong> ends the session. To select text while the program uses the mouse, hold
              Option and drag on a Mac (Shift elsewhere), then Cmd-C. {PREFIX_LABEL}, then ↑ ↓ switches sessions.
              New session first checks the harness's provider: if the control plane needs to sign in, a dialog
              runs the sign-in inside the control plane after a passkey confirmation; if the provider can't be
              reached, it says why and starts nothing. A yellow "sign in again" line on a session means the provider
              refused the control plane's credential. Antigravity CLI uses the control plane's own Google sign-in
              (sign in on Google's page, then paste the code it shows); there is no Google API key. Its status comes
              from its hooks and from the status it prints on its terminal: a red dot means its turn failed.
            </li>
          </ul>
        </section>
        <section>
          <h3>The player</h3>
          <p>
            The line under the header on Agent graph, File changes and Commits: <strong>⏮</strong> go to start, step
            back, play or pause, speed, <strong>⏭</strong> go to end and the scrubber. In the live run it follows now
            until you pause or drag; ⏭ follows again. In a past run ⏭ stops at the run's end. Switch runs from Runs in
            the menu. It never affects the terminals, which are always live.
          </p>
        </section>
        <section>
          <h3>Runs in the menu</h3>
          <p>
            Under each sandbox, <strong>Runs</strong> lists the live run and the past ones. A past run opens as a
            replay; <strong>Delete</strong> removes its recording after a passkey check.
          </p>
        </section>
        <section>
          <h3>The security bar</h3>
          <p>
            The bar at the bottom: security events from every sandbox. Collapsed it shows how many are new and the
            latest one, and turns red when a new one is a warning or worse; ▴ opens it, ▾ closes it. Yellow approval
            banners at the top wait for your decision and never collapse. A <strong>Budget reached</strong> banner
            means a run has used its budget (set in its <code>sandbox.yaml</code>) and its next model request waits;
            <strong>Continue</strong> asks for your passkey and allows one more budget. A sandbox's Details show its
            budget and what the live run has used.
          </p>
        </section>
        <section>
          <h3>Notifications</h3>
          <p>
            Settings › <strong>Notifications on this device</strong> (when the server sends them) tells you when a
            session needs your answer, finishes or fails its turn, a run reaches its budget, or a sandbox is frozen. A notification says only
            that, never what was asked or done; tap it to open that session's terminal and answer there. On an
            iPhone or iPad, add this page to the home screen and turn notifications on from there.
          </p>
        </section>
        <section>
          <h3>On a phone</h3>
          <ul>
            <li>☰ opens the menu, with the Guide and Settings at its bottom. The tabs are icons under the header.</li>
            <li>
              Terminals: tap the session line to switch sessions; ⋯ holds Interrupt, Attach file and Close session.
            </li>
            <li>
              Tap the terminal to type. While the keyboard is open, a key bar sits above it: Esc, Tab, ↑, ↓,{" "}
              <strong>Send ⏎</strong> and Ctrl. The keyboard's return key starts a new line in the prompt;{" "}
              <strong>Send ⏎</strong> sends it. Tap Ctrl, then a letter, for a control key (Ctrl, then C interrupts
              the shell).
            </li>
            <li>
              Drag up or down to scroll. Press and hold for <strong>Select</strong> (drag the handle, then Copy) or{" "}
              <strong>Paste</strong>.
            </li>
            <li>Agent graph: the agent's panel opens from the bottom; ⋯ in the player holds go to start, step back and speed.</li>
          </ul>
        </section>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn primary" onClick={close}>
          Close
        </button>
      </div>
    </Dialog>
  );
}
