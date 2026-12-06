// Keyboard shortcuts for the single-session view. The prefix is Ctrl-Space (Ctrl-B belongs to the programs in the
// terminals); after it, within PREFIX_TIMEOUT_MS:
//   ↑ / ↓  the previous / next session in the list     c  a new session
//   Ctrl-Space again   sends a literal Ctrl-Space (NUL) to the shown session     Esc  cancel
// No shortcut closes a session: Close in the toolbar is the only way.
// Terminals pass every key event here first (xterm's custom key handler); the window listener covers focus
// elsewhere on the page. A consumed key never reaches the terminal.

export const PREFIX_LABEL = "Ctrl-Space";
export const PREFIX_TIMEOUT_MS = 3000;

export type PrefixCommand = { kind: "step"; step: 1 | -1 } | { kind: "new" } | { kind: "literal" };

export const isPrefix = (event: KeyboardEvent): boolean =>
  event.ctrlKey && !event.altKey && !event.metaKey && (event.code === "Space" || event.key === " ");

/** The command for a key typed after the prefix, or null (unknown keys just cancel the prefix). */
export function commandFor(event: KeyboardEvent): PrefixCommand | null {
  if (isPrefix(event)) return { kind: "literal" };
  switch (event.key) {
    case "ArrowUp":
      return { kind: "step", step: -1 };
    case "ArrowDown":
      return { kind: "step", step: 1 };
    case "c":
      return { kind: "new" };
    default:
      return null;
  }
}

const MODIFIER_KEYS = new Set(["Shift", "Control", "Alt", "Meta", "CapsLock"]);

export class PrefixKeys {
  private armed = false;
  private swallow = false; // the keypress/keyup that follow a consumed keydown
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(
    private readonly run: (command: PrefixCommand) => void,
    private readonly onArmed: (armed: boolean) => void = () => undefined,
  ) {}

  get isArmed(): boolean {
    return this.armed;
  }

  /** Returns true when the event is consumed (the caller then keeps it from the terminal and the page). */
  handle(event: KeyboardEvent): boolean {
    if (event.type !== "keydown") {
      const consumed = this.swallow;
      if (event.type === "keyup") this.swallow = false;
      return consumed;
    }
    if (!this.armed) {
      if (!isPrefix(event)) return false;
      this.arm(true);
      this.consume(event);
      return true;
    }
    if (MODIFIER_KEYS.has(event.key)) return true; // a modifier on its own keeps the prefix armed
    this.arm(false);
    this.consume(event);
    if (event.key === "Escape") return true;
    const command = commandFor(event);
    if (command) this.run(command);
    return true;
  }

  cancel(): void {
    this.arm(false);
  }

  private consume(event: KeyboardEvent): void {
    this.swallow = true;
    event.preventDefault();
    event.stopPropagation();
  }

  private arm(on: boolean): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = on ? setTimeout(() => this.arm(false), PREFIX_TIMEOUT_MS) : undefined;
    if (this.armed !== on) {
      this.armed = on;
      this.onArmed(on);
    }
  }
}
