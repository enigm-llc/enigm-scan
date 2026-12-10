import { expect, it } from "vitest";
import { checkDetail, checkName, evidenceText, nativeText } from "./native";

/** What the integrity rules write (agent/core ios_integrity.rs,
 *  android_processes.rs), as the detection corpus produces it. */
const EVIDENCE = [
  "/System/Library/CoreServices/SpringBoard.app/SpringBoard: one frame of an Apple process lay outside the programs and libraries it had loaded (0x2a0c41000)",
  "Suspicious app not installed from the App Store or MDM: com.example",
  "Detected downgrade of package com.example.app from vers 20 to vers 10",
  "Potentially suspicious crash in process 'surfaceflinger' running as UID '1000' in tombstone 'tombstone_03' at 2026-01-01T10:00:00Z",
  'Found accessibility service: "com.example/.Watch" (enabled and bound)',
  "Found process entry in ZPROCESS but not in ZLIVEUSAGE: bh at 2026-01-01",
  "System partition /system is mounted as read-write (rw). This may indicate system modifications.",
  "Certificate authority installed: Example CA",
  "Suspicious iMessage attachment x.gif on 2026-01-01",
  "d7/d739edd2a2a8cecb4d8339bc5026f17b3e038b96: onboardingaggregator.family.microsoft.com (subdomain of family.microsoft.com) — MicrosoftFamilySafe (watchware); seen 3 more time(s)",
  "/private/var/db/com.apple.xpc.roleaccountd.staging/exec/16777222.111202533.xpc/com.apple.NRD.UpdateBrainService: a program ran where iOS stages Apple's own services, without Apple's system signature",
  'Configuration profile "Personal certificate" from Example Certification Authority (localhost.1A2B3C4D), installed 2026-04-15T06:20:02Z: installs a certificate, which can decrypt secure connections only if it is a certificate authority turned on in Certificate Trust Settings',
  'Configuration profile "Office" (com.example.office): enrols the iPhone in remote device management; installs a certificate authority, which can decrypt secure connections once it is turned on in Certificate Trust Settings; sends all web traffic through a proxy',
  "/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent: an Apple process was running code that is in none of the programs and libraries it had loaded, at 2 addresses (0x2a0c41000, 0x2a0c41010)",
  "/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService: crashed with a pointer authentication failure on 2026-11-19T22:14:03.00+01:00",
  "/data/local/tmp/wd/loader: a system process (zygote, user root) ran a program from the temporary folder of USB debugging, where Android keeps no system code",
  "/private/var/containers/Bundle/Application/1E5B9C2A-8F3D-4B6E-9A1C-7D2F4E8B3A60/Tracker.app/Tracker: an app signed for development was running; such apps are installed from a computer, not from the App Store",
  "/private/var/db/com.apple.xpc.roleaccountd.staging/libhelper.dylib: a library was loaded from a system database folder, where iOS and App Store apps never keep code; loaded by /System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent",
  "/private/var/tmp/bh: its code no longer matched its signature, yet it kept running",
  "/private/var/tmp/bh: started by the app /private/var/containers/Bundle/Application/92276658-1E27-A1C0-8A6A-63EC24EDE6A4/WhatsApp.app/WhatsApp; App Store apps cannot start other programs",
  "System integrity: the iPhone is jailbroken: programs ran from a jailbreak's folders (/Library/TweakInject/TweakInject.dylib); the system volume was mounted writable, which only a jailbreak does; the system volume was not sealed, which only a jailbreak does",
  "com.russian.signato.renewis: an app installed outside the system runs with the identity of Android's own system (user ID 1000)",
  "com.spotify.music:remote: a process ran as root, the system administrator, inside an app's sandbox (untrusted_app), which Android never allows",
  "com.hidden.agent: an app process ran with user ID 10391 (u0_a391, untrusted_app), which belongs to no app in the list of installed apps nor in the system's records",
  "/usr/libexec/xyzd: the kernel's code-signing enforcement was off for it; a debugger had taken control of it, which iOS allows only for apps in development",
  "/private/var/tmp/x: it was signed ad hoc, without a certificate, which iOS allows only for its own system",
  "/private/var/containers/Bundle/Application/A/Helper.app/Helper (com.example.helper): an app that is not Apple's ran with the signature of Apple's own system",
  "System integrity: the system volume was not sealed, which only a jailbreak does; the kernel's code-signing protections were off for 3 process(es)",
  "System integrity: a superuser (root) service was running: magiskd",
  "/data/local/tmp/helper: a program copied to the phone was running with the access of USB debugging, from the temporary folder of USB debugging",
  "/sdcard/x: a system process (vendor_init, user root) ran a program from shared storage, which apps can write, where Android keeps no system code",
  "/data/data/com.example.game/files/agent: a system process (init, user root) ran a program from an app's private folder, where Android keeps no system code",
  "/System/Library/x/imagent: crashed with a pointer authentication failure",
  "Attachment folders of Messages were emptied on 2026-11-13T10:04:54Z (Library/SMS/Attachments/65, Library/SMS/Attachments/65/05): BackupAgent, a program iOS attributes to no service and does not have, used the network just after",
  "Attachment folders of Messages were emptied on 2026-11-20T10:10:30Z (Library/SMS/Attachments/e1, Library/SMS/Attachments/e1/09): imagent, which reads Messages, crashed just before",
  "BackupAgent: a program that used the network on 2026-11-13T10:05:14Z, attributed by iOS to no service, is named like the iOS program BackupAgent2, and no iOS program has its name (1.0 MB)",
  "CommsCenterRootHelper: a program that used the network from 2026-11-19T03:12:58Z to 2026-11-19T03:13:30Z, attributed by iOS to no service, is named like the iOS program CommCenterRootHelper, and no iOS program has its name (12 KB)",
  "Protection against harmful apps is turned off: Google Play Protect does not check apps; apps installed from a computer over USB are not checked",
  "System integrity: the system image holds native libraries in its framework folders, where Android keeps none (binder.so), as in firmware built with the Triada backdoor",
  "The temporary folder of USB debugging holds files written by root on a phone that is not rooted: /data/local/tmp/wd",
  "com.device.assist.service: installed from a computer over USB (ADB), not from an app store; its restricted settings were allowed, which Android blocks for apps from outside the stores; its name uses system-like words (device, service); accessibility service enabled (can read the screen and typing); permissions granted: SMS, microphone",
  "com.jnative.pluginshideapp: an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools (its code is in /data/app/~~q/com.jnative.pluginshideapp-z)",
  "image.gif: an attachment named as an image is a PDF document, the way FORCEDENTRY reached the image decoder; received on 2026-11-17T22:01:00Z",
  "launchafd: a program that used the network from 2026-11-19T03:12:40Z to 2026-11-19T03:15:02Z, attributed by iOS to no service, is named like the iOS program launchd, and no iOS program has its name (3.2 MB)",
  "pass.pkpass: a Wallet pass holds a WebP image, the way BLASTPASS was delivered; received on 2026-11-16T09:30:00Z",
  "/x/bh: delayed 1 reboot(s) in shutdown.log; its name imitates the iOS program launchd",
  "photo.jpg: an attachment named as an image is a Photoshop document, the way FORCEDENTRY reached the image decoder",
  "System integrity: programs on the system partitions run with their owner's rights for anyone (setuid), which Android has not used since version 4.3: /system/bin/rilcap; root left files in the temporary folder of USB debugging: /data/local/tmp/frida-server",
  "Protection against harmful apps is turned off: unknown apps are not sent to Google for checking; security apps are turned off: com.bitdefender.security",
  "com.x: an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools",
  "Attachment folders of Messages were emptied on 2026-11-20T10:10:30Z (Library/SMS/Attachments/aa/01): bh, a program iOS attributes to no service and does not have, used the network just before",
];
const TEXTS = [
  "Review point: the name appears only in what was written or read in an app (a conversation, a note, a page kept in a cache, a document or something received), not in a setting or a connection. Someone may have read or asked about it; spyware leaves its addresses in settings, connections and the system's records, which were checked separately.",
  "If you do not remember reading or writing about it, keep the report and ask an expert to review the phone.",
  "Review point: a single frame outside every library is most often the phone's own record of the stack going astray for one step, not code. Code injected by an exploit shows at several places.",
  "Run the check again later. If it appears again, or in other Apple processes, keep the report and ask an expert to review the phone before resetting or updating it.",
  "Review point: the browser kept a visit to the website of a stalkerware or monitoring product. Visiting a website installs nothing; it can also be someone researching such products.",
  "If you did not visit this site, someone else with access to the phone may have. Check the apps installed and the accounts signed in, and ask a support organisation for help if you feel watched.",
  "Review point: this app came with the phone's system, and only its name matches published spyware. Spyware names itself after system components; counterfeit firmware can also ship spyware preinstalled.",
  "Check in Settings > Apps whether this app belongs to the phone's maker. If the phone was bought second-hand or from an unknown seller, have it reviewed by an expert.",
  "Behavioural detection: no published indicator names this program. iOS places only Apple's signed services in this folder; spyware has hidden in it before.",
  "Behavioural detection: no published indicator names this code. On an iPhone, code runs only from signed programs and libraries; code outside them in an Apple process is how exploits run code they have injected.",
  "Behavioural detection: no published indicator names this library. Spyware that hides inside other processes loads its code from such folders; jailbreak tools can too.",
  "Behavioural detection: no published indicator names this process. Apps never run as root; a process that does inside an app's sandbox has escaped it through a flaw in Android, as root exploits do.",
  "Behavioural detection: no published indicator names this process. Every app process runs with the user ID of an installed app; one that belongs to none comes from an app hidden from both lists, as Predator hid its apps. An app installed or removed while the scan ran can also cause it once.",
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
  "If you did not install this app from a computer yourself, keep the report and ask an expert to review the phone before deleting it; then change your Apple Account password.",
  "If you did not modify this phone yourself, ask an expert to review it before using it for sensitive conversations: a modified system loses protections that stop spyware.",
  "If you do not recognise it, ask an expert to review the phone before you keep using it for sensitive communication.",
  "Behavioural detection: no published indicator names these files. Only the USB debugging shell writes in this folder; Predator's loader worked as root in /data/local/tmp/wd, and forensic unlocking tools copy their programs there.",
  "Behavioural detection: no published indicator names this app. Android lists every installed app; spyware that controls the system, such as Predator, removes itself from that list but not from the system's own records.",
  "Behavioural detection: no published indicator names this app. Its combination of concealment and surveillance capabilities is the one used by stalkerware and mercenary spyware.",
  "Behavioural detection: no published indicator names this file. Messages attachments are never packed this way by Apple's apps; FORCEDENTRY sent PDF files named as GIF images and BLASTPASS sent Wallet passes holding WebP images, so that iOS read them with a vulnerable decoder.",
  "Parental-control, anti-theft and device-management tools can behave the same way when installed knowingly by the owner.",
  "Review point: Pegasus named its programs like iOS's own with a letter changed, and Operation Triangulation ran as BackupAgent, a program iOS no longer has. A program of an older iOS version can also be named like a current one.",
  "Review point: rooting or unlocking a phone is sometimes done by its owner. It also removes the protections that keep spyware out and lets it hide from scans like this one.",
  "Review point: some people turn these off themselves. Spyware installed with the phone in hand often starts so: NoviSpy's installers turned Play Protect off over USB, and Morpheus turns security apps off.",
  "Review point: zero-click attacks delete the message that carried them, which empties these folders seconds after the service that read it crashed (NICKNAME) or before their program used the network (Operation Triangulation). Deleting a conversation also empties them.",
  "Do not delete the message or reset the phone yet: preserve the report and contact a qualified incident responder or a support organisation for people targeted by surveillance. Turning on Lockdown Mode blocks such attachments.",
  "If you did not delete messages then, keep the phone as it is, preserve the report and ask an expert to review it. Turning on Lockdown Mode blocks most attachments that such attacks use.",
  "If you did not install this app yourself, do not uninstall it yet: preserve the report, keep the phone away from sensitive conversations and contact a qualified incident responder or a support organisation for people targeted by surveillance.",
  "If you did not turn these off yourself, turn them back on in Settings, check the apps installed recently and ask an expert to review the phone.",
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
  [
    "android_system_tampering",
    "7 apps in the system's records compared with the list of installed apps; the temporary folder of USB debugging (1 entries), the framework folders and the system partitions checked for programs that should not be there; Play Protect's settings and 1 disabled apps checked. 0 sign(s) of tampering.",
  ],
  [
    "android_system_tampering",
    "7 apps in the system's records compared with the list of installed apps; the temporary folder of USB debugging (3 entries), the framework folders and the system partitions checked for programs that should not be there; Play Protect's settings and 1 disabled apps checked. 1 sign(s) of tampering.",
  ],
  [
    "android_system_tampering",
    "8 apps in the system's records compared with the list of installed apps; the temporary folder of USB debugging (1 entries), the framework folders and the system partitions checked for programs that should not be there; Play Protect's settings and 1 disabled apps checked. 1 sign(s) of tampering.",
  ],
  [
    "ios_backup_traces",
    "3 programs that used the network checked for names imitating iOS programs; 2 attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; 2 attachments checked for documents disguised as images and Wallet passes holding WebP images. 0 sign(s) of how spyware has worked.",
  ],
  [
    "ios_backup_traces",
    "3 programs that used the network checked for names imitating iOS programs; 2 attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; 3 attachments checked for documents disguised as images and Wallet passes holding WebP images. 1 sign(s) of how spyware has worked.",
  ],
  [
    "ios_backup_traces",
    "3 programs that used the network checked for names imitating iOS programs; 4 attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; 2 attachments checked for documents disguised as images and Wallet passes holding WebP images. 1 sign(s) of how spyware has worked.",
  ],
  [
    "ios_backup_traces",
    "4 programs that used the network checked for names imitating iOS programs; 4 attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; 2 attachments checked for documents disguised as images and Wallet passes holding WebP images. 2 sign(s) of how spyware has worked.",
  ],
  [
    "ios_backup_traces",
    "5 programs that used the network checked for names imitating iOS programs; 2 attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; 2 attachments checked for documents disguised as images and Wallet passes holding WebP images. 2 sign(s) of how spyware has worked.",
  ],
];
const LANGUAGES = ["es", "fr", "de", "it", "pt"] as const;
/** Enigm's own words, which must not be left in English. */
const ENGLISH =
  /\b(which|was running|were running|ran as root|ran a program|ran with|loaded by|was loaded|started by|no longer|only a jailbreak|Review point|Behavioural|stack frame|pointer authentication|sign\(s\)|process\(es\)|checked|emptied|attachment|Wallet pass holds|named like|imitating|imitates|tampering|records|harmful apps|turned off|security apps|framework folders|temporary folder|USB debugging|crashed just|used the network|is missing|Suspicious app|Detected downgrade|suspicious crash|Found accessibility|mounted as read-write|Certificate authority installed|iMessage attachment|Found process entry)\b/;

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
      "/x: one frame of an Apple process lay outside the programs and libraries it had loaded (0x2a0c41000)",
      "es",
    ),
  ).toBe(
    "/x: un marco de un proceso de Apple quedaba fuera de los programas y bibliotecas que había cargado (0x2a0c41000)",
  );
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
