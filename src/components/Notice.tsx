import { useEffect, type ReactNode } from "react";
import { toast } from "../desktop/toast";

/**
 * A message for the person: shown at the top of the window and gone after a
 * few seconds, or, for an error the screen depends on (`stays`), when the
 * person acts again (see Toaster). Actions that go with it, such as "Try again",
 * stay on the screen where they belong.
 */
export function Notice({
  message,
  tone = "error",
  stays = false,
  children,
}: {
  message: string;
  tone?: "error" | "info" | "success";
  /** An error the screen depends on: it stays until the person acts. */
  stays?: boolean;
  children?: ReactNode;
}) {
  useEffect(() => {
    if (tone === "error") toast.error(message, { stays });
    else toast[tone](message);
  }, [message, tone, stays]);
  return children ? <div className="notice-actions">{children}</div> : null;
}
