import { expect, it } from "vitest";
import { checkDetail, checkName, evidenceText, nativeText } from "./native";

/** What the integrity rules write (agent/core ios_integrity.rs,
 *  android_processes.rs), as the detection corpus produces it. */
const EVIDENCE = [
  "/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent: an Apple process was running code that is in none of the programs and libraries it had loaded, seen in 2 stack frame(s)",
  "/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService: crashed with a pointer authentication failure on 2026-11-19T22:14:03.00+01:00",
  "/data/local/tmp/wd/loader: a system process (zygote, user root) ran a program from the temporary folder of USB debugging, where Android keeps no system code",
  "/private/var/containers/Bundle/Application/1E5B9C2A-8F3D-4B6E-9A1C-7D2F4E8B3A60/Tracker.app/Tracker: an app signed for development was running; such apps are installed from a computer, not from the App Store",
  "/private/var/db/com.apple.xpc.roleaccountd.staging/libhelper.dylib: a library was loaded from a system database folder, where iOS and App Store apps never keep code; loaded by /System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent",
  "/private/var/tmp/bh: its code no longer matched its signature, yet it kept running",
  "/private/var/tmp/bh: started by the app /private/var/containers/Bundle/Application/92276658-1E27-A1C0-8A6A-63EC24EDE6A4/WhatsApp.app/WhatsApp; App Store apps cannot start other programs",
  "System integrity: the iPhone is jailbroken: programs ran from a jailbreak's folders (/Library/TweakInject/TweakInject.dylib); the system volume was mounted writable, which only a jailbreak does; the system volume was not sealed, which only a jailbreak does",
  "com.russian.signato.renewis: an app installed outside the system runs with the identity of Android's own system (user ID 1000)",
  "com.spotify.music:remote: a process ran as root, the system administrator, inside an app's sandbox (untrusted_app), which Android never allows",
  "/usr/libexec/xyzd: the kernel's code-signing enforcement was off for it; a debugger had taken control of it, which iOS allows only for apps in development",
  "/private/var/tmp/x: it was signed ad hoc, without a certificate, which iOS allows only for its own system",
  "/private/var/containers/Bundle/Application/A/Helper.app/Helper (com.example.helper): an app that is not Apple's ran with the signature of Apple's own system",
  "System integrity: the system volume was not sealed, which only a jailbreak does; the kernel's code-signing protections were off for 3 process(es)",
  "System integrity: a superuser (root) service was running: magiskd",
  "/data/local/tmp/helper: a program copied to the phone was running with the access of USB debugging, from the temporary folder of USB debugging",
  "/sdcard/x: a system process (vendor_init, user root) ran a program from shared storage, which apps can write, where Android keeps no system code",
  "/data/data/com.example.game/files/agent: a system process (init, user root) ran a program from an app's private folder, where Android keeps no system code",
  "/System/Library/x/imagent: crashed with a pointer authentication failure",
];
const TEXTS = [
  "Behavioural detection: no published indicator names this code. On an iPhone, code runs only from signed programs and libraries; code outside them in an Apple process is how exploits run code they have injected.",
  "Behavioural detection: no published indicator names this library. Spyware that hides inside other processes loads its code from such folders; jailbreak tools can too.",
  "Behavioural detection: no published indicator names this process. Apps never run as root; a process that does inside an app's sandbox has escaped it through a flaw in Android, as root exploits do.",
  "Behavioural detection: no published indicator names this process. Only Apple's system starts programs on an iPhone; an app that does has escaped the limits iOS sets for apps.",
  "Behavioural detection: no published indicator names this process. iOS stops any process whose code does not match its signature; only an exploit of the system, or a jailbreak, keeps such a process running.",
  "Behavioural detection: no published indicator names this program. Android's own programs run from its read-only partitions; implants planted through root exploits, such as Predator's, ran from writable folders like this one.",
  "Review point: developers install their own apps this way, and some tools install apps from outside the App Store like this. Stalkerware installed by someone with access to the phone can arrive the same way.",
  "Review point: jailbreaking an iPhone is sometimes done by its owner. It also removes the protections that keep spyware out and lets it hide from scans like this one.",
  "Review point: only apps signed with the phone maker's own key can do this. Some makers install their apps this way; such keys have also leaked and signed malware that then controls the phone.",
  "Review point: this protection stops a process that follows a forged code pointer, which is how exploits take control; a failed attempt makes it crash. A bug in Apple's software can cause it too.",
  "Do not reset or update the phone yet: preserve the report and contact a qualified incident responder or a support organisation for people targeted by surveillance. A reboot interrupts most mercenary spyware but does not remove the means of reinfection.",
  "Do not reset the phone yet: preserve the report, keep the phone away from sensitive conversations and contact a qualified incident responder or a support organisation for people targeted by surveillance.",
  "If you are at risk of targeted surveillance, update iOS, turn on Lockdown Mode and ask an expert to review the phone.",
  "If you did not install this app from a computer yourself, delete it and change your Apple Account password.",
  "If you did not modify this phone, treat it as compromised: stop using it for sensitive communication and have it examined by an expert.",
  "If you do not recognise it, ask an expert to review the phone before you keep using it for sensitive communication.",
];
const DETAILS: Array<[string, string]> = [
  [
    "android_running_processes",
    "43 running processes checked for root inside an app's sandbox, programs run from writable storage and superuser services; 2 apps installed outside the system checked for the identity of Android's own system. 0 sign(s) of a compromised system.",
  ],
  [
    "android_running_processes",
    "43 running processes checked for root inside an app's sandbox, programs run from writable storage and superuser services; 3 apps installed outside the system checked for the identity of Android's own system. 1 sign(s) of a compromised system.",
  ],
  [
    "android_running_processes",
    "45 running processes checked for root inside an app's sandbox, programs run from writable storage and superuser services; 2 apps installed outside the system checked for the identity of Android's own system. 2 sign(s) of a compromised system.",
  ],
  [
    "ios_code_integrity",
    "107 running processes checked: their code signature, which process started each one, the code 107 of them were running and the 128 libraries they had loaded. 0 sign(s) of code that is neither Apple's nor an installed app's.",
  ],
  [
    "ios_code_integrity",
    "107 running processes checked: their code signature, which process started each one, the code 107 of them were running and the 129 libraries they had loaded. 0 sign(s) of code that is neither Apple's nor an installed app's.",
  ],
  [
    "ios_code_integrity",
    "107 running processes checked: their code signature, which process started each one, the code 107 of them were running and the 129 libraries they had loaded. 2 sign(s) of code that is neither Apple's nor an installed app's.",
  ],
  [
    "ios_code_integrity",
    "108 running processes checked: their code signature, which process started each one, the code 108 of them were running and the 128 libraries they had loaded. 0 sign(s) of code that is neither Apple's nor an installed app's.",
  ],
  [
    "ios_code_integrity",
    "108 running processes checked: their code signature, which process started each one, the code 108 of them were running and the 128 libraries they had loaded. 2 sign(s) of code that is neither Apple's nor an installed app's.",
  ],
  [
    "ios_system_volume",
    "The system volume was modified: it was not sealed and read-only.",
  ],
  [
    "ios_system_volume",
    "The system volume was sealed and read-only, as on every unmodified iPhone.",
  ],
  [
    "ios_code_integrity",
    "1 running processes checked: their code signature, which process started each one, the code 1 of them were running and the 1 libraries they had loaded. 1 sign(s) of code that is neither Apple's nor an installed app's.",
  ],
  [
    "android_running_processes",
    "The phone did not list its running processes, so they were not checked.",
  ],
];
const LANGUAGES = ["es", "fr", "de", "it", "pt"] as const;
/** Enigm's own words, which must not be left in English. */
const ENGLISH =
  /\b(which|was running|were running|ran as root|ran a program|ran with|loaded by|was loaded|started by|no longer|only a jailbreak|Review point|Behavioural|stack frame|pointer authentication|sign\(s\)|process\(es\)|checked)\b/;

it("translates every text of the integrity rules in every language", () => {
  for (const language of LANGUAGES) {
    for (const text of EVIDENCE) {
      const out = evidenceText(text, language);
      expect(out, `${language}: ${text}`).not.toMatch(ENGLISH);
      expect(out).not.toBe(text);
    }
    for (const text of TEXTS) {
      const out = nativeText(text, language);
      expect(out, `${language}: ${text}`).not.toBe(text);
      expect(out).not.toMatch(ENGLISH);
    }
    for (const [id, detail] of DETAILS) {
      const out = checkDetail(id, detail, language);
      expect(out, `${language}: ${detail}`).not.toBe(detail);
      expect(out).not.toMatch(ENGLISH);
      expect(checkName(id, language)).not.toBe(id);
    }
  }
});

it("keeps paths and counts as they are, and agrees with them", () => {
  const library = EVIDENCE.find((e) =>
    e.includes("a library was loaded from"),
  )!;
  expect(evidenceText(library, "es")).toContain(
    "se cargó una biblioteca desde una carpeta de bases de datos del sistema",
  );
  expect(evidenceText(library, "es")).toContain(
    "/private/var/db/com.apple.xpc.roleaccountd.staging/libhelper.dylib",
  );
  expect(
    evidenceText(
      "/x: an Apple process was running code that is in none of the programs and libraries it had loaded, seen in 1 stack frame(s)",
      "es",
    ),
  ).toMatch(/visto en un marco de pila$/);
  expect(
    checkDetail(
      "ios_code_integrity",
      DETAILS.find(([id]) => id === "ios_code_integrity")![1],
      "es",
    ),
  ).toMatch(
    /^1\d\d procesos en ejecución revisados: .* \d+ bibliotecas cargadas\. \d (indicio|indicios) de código/,
  );
  expect(
    evidenceText(
      "/data/local/tmp/wd/loader: a system process (zygote, user root) ran a program from the temporary folder of USB debugging, where Android keeps no system code",
      "it",
    ),
  ).toBe(
    "/data/local/tmp/wd/loader: un processo di sistema (zygote, utente root) ha eseguito un programma dalla cartella temporanea del debug USB, dove Android non tiene codice di sistema",
  );
  expect(
    evidenceText(
      "/data/local/tmp/wd/loader: a system process (zygote, user root) ran a program from the temporary folder of USB debugging, where Android keeps no system code",
      "pt",
    ),
  ).toContain(
    "executou um programa a partir da pasta temporária da depuração USB",
  );
});
