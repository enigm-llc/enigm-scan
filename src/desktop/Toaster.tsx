import { useEffect, useState } from "react";
import { CircleAlert, CircleCheck, Info } from "lucide-react";
import { dismissToast, subscribeToasts, type Toast } from "./toast";

const ICONS = { error: CircleAlert, info: Info, success: CircleCheck };

/**
 * Messages at the top of the window, as in Enigm Command: a rounded pill,
 * red for errors, green for success, neutral otherwise. A message that
 * leaves on its own also leaves when clicked; one that stays (an error the
 * screen depends on) goes when the person acts again.
 */
export function Toaster() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  useEffect(() => subscribeToasts(setToasts), []);
  return (
    <div className="toaster" aria-live="polite">
      {toasts.map(({ id, tone, message, stays }) => {
        const Icon = ICONS[tone];
        const role = tone === "error" ? "alert" : "status";
        const content = (
          <>
            <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{message}</span>
          </>
        );
        return stays ? (
          <div key={id} className={`toast is-${tone}`} role={role}>
            {content}
          </div>
        ) : (
          <button
            key={id}
            className={`toast is-${tone}`}
            role={role} // NOSONAR: a button that announces itself
            onClick={() => dismissToast(id)}
          >
            {content}
          </button>
        );
      })}
    </div>
  );
}
