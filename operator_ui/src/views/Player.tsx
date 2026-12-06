import { useApp, useController } from "../ui/context";
import { EndIcon, MoreIcon, StartIcon } from "../ui/icons";
import { MenuButton } from "../ui/Menu";
import { clockText, goEnd, goStart, isRunning, nextSpeed, scrub, stepBack, togglePlay } from "../ui/player";
import { usePhone } from "./Workspace";

/**
 * The run clock, one compact line under the header (never on the Terminals tab): the time, ⏮ go to start, step back,
 * play/pause, speed, ⏭ go to end and the scrubber. It drives File changes, Commits and the agent graph (never the
 * terminals). ⏭ in the live run follows now again; in a past run it stops at the run's end. It never switches runs:
 * only the Runs menu does. On a phone: play/pause, the time, the scrubber and ⏭; go to start, step back and speed are
 * in a small menu.
 */
export function PlayerBar() {
  const controller = useController();
  const p = useApp((s) => s.player);
  const phone = usePhone();
  if (!p) return null;
  const running = isRunning(p);
  const span = Math.max(1, p.end - p.start);
  const time = (
    <span class="player-time mono" title="The player's time (when things happened, by the control plane's clock)">
      {clockText(p.t)}
    </span>
  );
  const play = (
    <button type="button" class="btn small play" aria-label={running ? "Pause" : "Play"} title={running ? "Pause" : "Play"} onClick={() => controller.player(togglePlay)}>
      {running ? "❚❚" : "▶"}
    </button>
  );
  const end = (
    <button
      type="button"
      class="btn small icon-btn"
      aria-label="Go to end"
      title={p.live ? "Go to end (follow the live run)" : "Go to end"}
      onClick={() => controller.player(goEnd)}
    >
      <EndIcon />
    </button>
  );
  return (
    <div class="player" role="group" aria-label="Run player">
      {phone ? (
        <>
          {play}
          {time}
        </>
      ) : (
        <>
          {time}
          <button type="button" class="btn small icon-btn" aria-label="Go to start" title="Go to start" onClick={() => controller.player(goStart)}>
            <StartIcon />
          </button>
          <button type="button" class="btn small" aria-label="Step back 10 seconds" title="Step back 10 seconds" onClick={() => controller.player(stepBack)}>
            −10s
          </button>
          {play}
          <button
            type="button"
            class="btn small speed"
            aria-label={`Speed ${p.speed}×, change`}
            title="Playback speed"
            onClick={() => controller.player(nextSpeed)}
          >
            {p.speed}×
          </button>
          {end}
        </>
      )}
      <input
        type="range"
        class="scrubber"
        min={0}
        max={span}
        step={1}
        value={Math.min(span, Math.max(0, p.t - p.start))}
        aria-label="Run time"
        aria-valuetext={clockText(p.t)}
        onInput={(e) => {
          const offset = Number((e.currentTarget as HTMLInputElement).value);
          controller.player((q) => scrub(q, q.start + offset));
        }}
      />
      {phone && end}
      {phone && (
        <MenuButton
          label="More player controls"
          class="player-more"
          place="below-right"
          items={[
            { label: "Go to start", onSelect: () => controller.player(goStart) },
            { label: "Step back 10 seconds", onSelect: () => controller.player(stepBack) },
            { label: `Speed ${p.speed}× (change)`, onSelect: () => controller.player(nextSpeed) },
          ]}
        >
          <MoreIcon />
        </MenuButton>
      )}
    </div>
  );
}
