import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";

export interface MenuItem {
  label: string;
  onSelect(): void;
  disabled?: boolean;
  /** A radio item (the theme): shown checked; choosing it keeps the menu open. */
  checked?: boolean;
  title?: string;
}

interface Props {
  /** The button's accessible name. */
  label: string;
  /** What the button shows: an icon, optionally with a visible label. */
  children: ComponentChildren;
  items: readonly (MenuItem | "separator")[];
  /** Where the menu opens relative to its button. */
  place?: "below-right" | "below-left" | "above-left" | "beside";
  class?: string;
  disabled?: boolean;
  title?: string;
}

/**
 * A button with a small pop-up menu of large rows (D style: square, 2px rules). Esc, a click outside or choosing an
 * item closes it (a checked item keeps it open); ↑ ↓ move between items. Used for the settings, the phone's session
 * actions and the phone player's extra controls.
 */
export function MenuButton({ label, children, items, place = "below-right", class: cls = "", disabled, title }: Props) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useLayoutEffect(() => {
    if (open) root.current?.querySelector<HTMLButtonElement>(".menu-item:not(:disabled)")?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const outside = (event: Event) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    const key = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation(); // not a key for the terminal behind
      setOpen(false);
      button.current?.focus();
    };
    document.addEventListener("pointerdown", outside, true);
    window.addEventListener("keydown", key, true);
    return () => {
      document.removeEventListener("pointerdown", outside, true);
      window.removeEventListener("keydown", key, true);
    };
  }, [open]);

  const move = (event: KeyboardEvent) => {
    const delta = event.key === "ArrowDown" ? 1 : event.key === "ArrowUp" ? -1 : 0;
    if (!delta) return;
    event.preventDefault();
    const all = [...(root.current?.querySelectorAll<HTMLButtonElement>(".menu-item:not(:disabled)") ?? [])];
    const at = all.indexOf(document.activeElement as HTMLButtonElement);
    all[(at + delta + all.length) % all.length]?.focus();
  };

  return (
    <div ref={root} class={`menu-wrap ${cls}`}>
      <button
        ref={button}
        type="button"
        class="btn icon-btn menu-trigger"
        aria-label={label}
        title={title ?? label}
        aria-haspopup="menu"
        aria-expanded={open}
        disabled={disabled}
        onClick={() => setOpen(!open)}
      >
        {children}
      </button>
      {open && (
        <div class={`menu menu-${place}`} role="menu" aria-label={label} onKeyDown={move}>
          {items.map((item, i) =>
            item === "separator" ? (
              <div key={`sep${i}`} class="menu-sep" role="separator" />
            ) : (
              <button
                key={item.label}
                type="button"
                class="menu-item"
                role={item.checked === undefined ? "menuitem" : "menuitemradio"}
                aria-checked={item.checked}
                disabled={item.disabled}
                title={item.title}
                onClick={() => {
                  if (item.checked === undefined) setOpen(false);
                  item.onSelect();
                }}
              >
                {item.checked !== undefined && <span class="menu-check" aria-hidden="true">{item.checked ? "■" : "□"}</span>}
                {item.label}
              </button>
            ),
          )}
        </div>
      )}
    </div>
  );
}
