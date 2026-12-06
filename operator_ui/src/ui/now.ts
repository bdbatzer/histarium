import { useEffect, useState } from "preact/hooks";

/** The current time, read again every *intervalMs* (countdowns: an approval's expiry, a frozen sandbox's shut down). */
export function useNow(intervalMs: number): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}
