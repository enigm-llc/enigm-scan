import { useEffect, useState } from "react";
import { CircleAlert, CircleCheck, Info, X } from "lucide-react";
import { dismissToast, subscribeToasts, type Toast } from "./toast";

const ICONS = { error: CircleAlert, info: Info, success: CircleCheck };

/**
 * Messages at the top of the window, as in Enigm Command: a rounded pill,
 * red for errors, green for success, neutral otherwise. Information and
 * success leave on their own after a few seconds, or when clicked; an error
 * stays, with a button to close it, until the person acts again.
 */
export function Toaster({ closeLabel }: Readonly<{ closeLabel: string }>) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  useEffect(() => subscribeToasts(setToasts), []);
  return (
    <div className="toaster" aria-live="polite">
      {toasts.map(({ id, tone, message }) => {
        const Icon = ICONS[tone];
        return tone === "error" ? (
          <div key={id} className="toast is-error" role="alert">
            <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{message}</span>
            <button
              type="button"
              className="toast-close"
              aria-label={closeLabel}
              title={closeLabel}
              onClick={() => dismissToast(id)}
            >
              <X size={15} strokeWidth={2} aria-hidden="true" />
            </button>
          </div>
        ) : (
          <button
            key={id}
            className={`toast is-${tone}`}
            role="status" // NOSONAR: a button that announces itself
            onClick={() => dismissToast(id)}
          >
            <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{message}</span>
          </button>
        );
      })}
    </div>
  );
}
