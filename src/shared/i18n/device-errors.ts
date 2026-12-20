import type { Language } from "./i18n";
type DeviceErrorCopy = {
  failed: string;
  consent: string;
  permission: string;
  adbBusy: string;
  exclusive: string;
  ios: string;
  android: string;
};
export const deviceErrorCopy: Record<Language, DeviceErrorCopy> = {
  es: {
    failed:
      "No detectamos el móvil: desbloquéalo, revisa el cable y vuelve a intentarlo.",
    consent:
      "Marca la casilla para confirmar que el móvil es tuyo o tienes permiso, y búscalo de nuevo.",
    permission:
      "Sin permiso USB para abrir el móvil: instala las reglas udev de Android y reconecta el cable.",
    adbBusy:
      "Otro programa (adb) usa el Android: ciérralo o ejecuta «adb kill-server» y reintenta.",
    exclusive:
      "El controlador USB de este Android no permite usarlo en exclusiva en Windows.",
    ios: "Reintentar con iPhone",
    android: "Reintentar con Android",
  },
  en: {
    failed:
      "We could not detect the phone: unlock it, check the cable and try again.",
    consent:
      "Tick the box to confirm the phone is yours or you have permission, then search again.",
    permission:
      "No USB permission to open the phone: install Android’s udev rules and replug the cable.",
    adbBusy:
      "Another program (adb) is using the Android: quit it or run “adb kill-server” and retry.",
    exclusive:
      "This Android’s USB driver does not allow exclusive access on Windows.",
    ios: "Retry with iPhone",
    android: "Retry with Android",
  },
  fr: {
    failed:
      "Téléphone non détecté : déverrouillez-le, vérifiez le câble et réessayez.",
    consent:
      "Cochez la case : le téléphone est à vous ou vous avez l’autorisation. Puis relancez.",
    permission:
      "Pas d’autorisation USB : installez les règles udev d’Android et rebranchez le câble.",
    adbBusy:
      "Un autre programme (adb) utilise l’Android : fermez-le ou lancez « adb kill-server ».",
    exclusive:
      "Le pilote USB de cet Android ne permet pas un accès exclusif sous Windows.",
    ios: "Réessayer avec iPhone",
    android: "Réessayer avec Android",
  },
  de: {
    failed:
      "Smartphone nicht erkannt: Entsperren Sie es, prüfen Sie das Kabel, versuchen Sie es erneut.",
    consent:
      "Bestätigen Sie mit dem Kästchen, dass Sie das Smartphone prüfen dürfen, und suchen Sie erneut.",
    permission:
      "Keine USB-Berechtigung: Installieren Sie die udev-Regeln für Android und stecken Sie neu ein.",
    adbBusy:
      "Ein anderes Programm (adb) nutzt das Android: beenden oder „adb kill-server“ ausführen.",
    exclusive:
      "Der USB-Treiber dieses Android erlaubt unter Windows keinen exklusiven Zugriff.",
    ios: "Mit iPhone erneut versuchen",
    android: "Mit Android erneut versuchen",
  },
  it: {
    failed:
      "Non rileviamo il telefono: sbloccalo, controlla il cavo e riprova.",
    consent:
      "Seleziona la casella per confermare che il telefono è tuo o hai il permesso, poi cercalo.",
    permission:
      "Nessun permesso USB: installa le regole udev di Android e ricollega il cavo.",
    adbBusy:
      "Un altro programma (adb) usa l’Android: chiudilo o esegui «adb kill-server» e riprova.",
    exclusive:
      "Il driver USB di questo Android non consente l’accesso esclusivo su Windows.",
    ios: "Riprova con iPhone",
    android: "Riprova con Android",
  },
  pt: {
    failed:
      "Não detetamos o telemóvel: desbloqueie-o, verifique o cabo e tente novamente.",
    consent:
      "Marque a caixa para confirmar que o telemóvel é seu ou tem autorização e procure de novo.",
    permission:
      "Sem permissão USB: instale as regras udev do Android e volte a ligar o cabo.",
    adbBusy:
      "Outro programa (adb) está a usar o Android: feche-o ou execute «adb kill-server».",
    exclusive:
      "O controlador USB deste Android não permite acesso exclusivo no Windows.",
    ios: "Tentar com iPhone",
    android: "Tentar com Android",
  },
};
// Only fixed application error identifiers may be displayed, never raw logs/paths.
const allowed = new Set([
  "consent_required",
  "ios_transport_unavailable",
  "ios_startup_timeout",
  "ios_discovery_timeout",
  "device_enumeration_failed",
  "adb_server_failed",
  "adb_server_timeout",
  "adb_port_unavailable",
  "adb_session_expired",
  "engine_start_failed",
  "engine_timeout",
  "engine_failed",
  "engine_integrity_failed",
  "engine_unavailable",
  "engine_not_installed",
  "engine_permissions_invalid",
  "engine_unreadable",
  "engine_wait_failed",
  "engine_pipe_failed",
  "engine_output_limit",
  "state_unavailable",
  "engine_path_invalid",
  "workspace_failed",
  "origin_denied",
  "invalid_request",
  "scan_running",
  "android_usb_permission",
  "android_adb_busy",
  "android_usb_not_exclusive",
]);
export function deviceErrorCode(error: unknown): string {
  const message = error instanceof Error ? error.message : error;
  if (typeof message === "string" && allowed.has(message)) return message;
  return "device_detection_failed";
}
