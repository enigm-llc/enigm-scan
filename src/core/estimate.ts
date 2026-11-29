// Remaining time of a step, shown while a phone is scanned, only from the
// progress the scan itself reports: the phone's copy percentage, then the
// MVT modules run out of the total.

/** Seconds left in a step. Its pace is measured from when it was
 *  first seen (`from` items done) to the last time the count moved
 *  (`done` items, `paced` seconds after), and the time since that last move
 *  (`since`) is taken off, so the figure counts down between moves instead
 *  of rising. Undefined until the step has moved enough to tell its pace. */
export function stepSecondsLeft(
  done: number,
  total: number,
  from: number,
  paced: number,
  since: number,
): number | undefined {
  const moved = done - from;
  if (
    total <= 0 ||
    done >= total ||
    paced < 30 ||
    moved <= 0 ||
    moved < total * 0.03
  )
    return undefined;
  return Math.max(0, (paced * (total - done)) / moved - since);
}
