# How detection works

What Enigm Scan looks for, how it decides what to report, what it cannot see,
and how we check that it detects what it should and warns about nothing else.

## Two kinds of result

- **Detections** are signs of spyware: a signed indicator found on the
  phone (`mvt.<uuid>` in the report's JSON), a behaviour that only spyware
  combines, or code that breaks a rule the phone's system enforces on every
  program (`enigm.behavior.*`), reported with the facts observed.
- **Review points** are things worth a look that ordinary phones can also
  have: apps with surveillance capabilities, look-alike links, profiles able to
  intercept traffic (a root certificate authority, which a person's own
  certificate or an intermediate authority is not, a VPN, proxy or DNS
  setting) or manage the phone, modified Android systems, unrecognised iPhone process
  locations, iPhone apps signed for development, programs run over USB
  debugging, Android apps with the system's identity, a crash typical of a
  failed exploit, programs named like iOS's own, Messages attachments
  deleted next to an attack, protections against harmful apps turned off,
  known monitoring apps such as parental-control apps, a system
  without its latest security updates (`enigm.heuristic.*`, `mvt.heuristic.*`,
  `watchware.<uuid>`), spyware domains and addresses published years ago
  (category `historical_*`), which may belong to someone else today, and the
  website of a stalkerware product visited in a browser
  (`visited_stalkerware_site`) or only named in what was written or read in
  an app or a message, such as a conversation with a chatbot
  (`mentioned_indicator`). A mercenary spyware domain in a message or a
  browser's history stays a detection: that is how such spyware is
  delivered.

Findings about the same app or process are shown together, led by the
strongest.

Every result says where it was seen, when, how confident it is and what it
does not prove. [REPORT-FORMAT.md](REPORT-FORMAT.md) lists the fields.

## Severity and confidence

Both follow the kind of evidence and its age, never a sum of signs:

- exact traces (file hashes, signing certificates, app and profile
  identifiers, file paths) are high severity and high confidence;
- names a program could share (process and file names, email addresses,
  system properties) are medium;
- domains and IP addresses are medium while recent and lose confidence as the
  indicator ages, because they are reassigned; once old (more than five years
  for a domain, two for an address) a match becomes a review point with its
  date.

When a source does not say when it published an indicator, its date is
treated as unknown, never as recent. A match is a sign to interpret, not
proof of an infection, and no figure is a probability of infection.

## What each part covers

- **Indicators.** More than 12,000 domains, IP addresses, file hashes, app
  identifiers, signing certificates, process names, file names and paths,
  email addresses, system properties and configuration profiles, from the
  public research listed in [intelligence/README.md](../intelligence/README.md).
  They are searched in the phone's copy, in MVT's results, in the Android app
  inventory, its APKs and open connections, in iPhone crash and diagnostic
  reports, the shutdown log and the system log, and in the network traffic
  when it is observed. Domains and addresses are searched in every text file
  of the copy, whatever its size, and in all the text of the Android bug
  report (its logs and crash dumps), however they are written: as a link, with
  a port or a path, inside another link or in JSON with escaped slashes
  (`agent/core/src/addresses.rs`, `bugreport.rs`). The bug report counts as
  searched only when its list of files is read to the end, holds as many as
  the archive says and every text file in it was read whole.
- **MVT.** The [Mobile Verification Toolkit](https://github.com/mvt-project/mvt)
  reads the iPhone backup and the Android bug report with its own modules and
  our signed indicators.
- **Android apps.** Without root, over USB: how each app was installed,
  whether it hides its icon, the special access it holds (accessibility,
  notifications, device administrator, keyboard, default SMS app, default
  phone app, call screening, always-on VPN), the sensitive permissions it was granted, its recent use of the
  microphone, camera, location and screen recording while not on screen
  (opening the app later does not cover it) and
  of drawing over other apps, and signs of a modified system. An app installed
  only in another space of the phone, such as a work profile, shows its icon
  there and is not taken for a hidden one. Every APK of
  each app is hashed, split parts included. The APK of each app that did not
  come from a store (Google Play, the phone maker's, F-Droid and its clients,
  Aurora Store) or the system image is copied over USB and its signing
  certificates read: stalkerware renamed to look harmless keeps its
  certificate, and a copy of an app whose developer publishes its
  certificates (`intelligence/official-apps.json`) signed with another one was
  rebuilt by someone else.
- **iPhone traces.** Crash reports and, with the deep check, the shutdown
  log, the process list and the system log of a sysdiagnose. The system log
  keeps days of entries, each naming the program that wrote it; only which
  programs ran, from where and when is read, never the messages. Some spyware
  has left processes running from folders where code never runs. A program
  chooses the name it shows in the process list; its real path is read from
  the spindump, and from iOS's reports on programs that use the phone
  heavily.
- **Code that breaks the system's rules.** Unknown spyware has no indicator,
  but it still has to run, and the phone's system sets rules on how code runs
  that spyware has to break. With the deep check, the sysdiagnose shows how
  each running iPhone process was signed and which process started it
  (`taskinfo.txt`), the code each was running and the libraries it had
  loaded (`spindump-nosymbols.txt`) and how the system volume was mounted
  (`mount.txt`). Detections: code running at two places or more outside every
  program and library an Apple process had loaded, as injected code does (a
  single frame is a review point: a stack walk that goes astray for one step
  looks the same, and addresses that cannot hold an instruction are not
  counted, nor those inside a system library that another process of the
  same phone lists, because iOS shares its libraries between processes and
  a process does not always list each one it runs, nor those inside the
  region iOS reserves for its shared cache in every process, from 0x180000000
  (6 GB since iOS 17.4, 4 GB before), where nothing of a process's own is
  ever mapped); a library loaded from a
  folder where iOS keeps no code; a program started by an app (App Store apps
  cannot start programs, and a parent started after its child is another
  process that reused its ID); a process whose code no longer matches its
  signature, or for which the kernel's code-signing protections are off; an
  app that is not Apple's carrying the signature of Apple's own system.
  Review points: an app signed for development; one crash of a service that
  handles what others send (messages, web, media, radios) with a pointer
  authentication failure, the trace a failed exploit leaves; a system volume
  that is not sealed and read-only, part of the jailbreak finding. On
  Android, without root, the running processes (`ps -A`) and the identity
  each app runs with: root inside an app's sandbox (Android's own app domains
  only, not a phone maker's domain whose name starts the same way), and a
  system process running a program from storage anyone can write, are
  detections (a developer debugging their own app through `run-as` is the
  app's business); a program
  copied over USB debugging and running with its access, and an app
  installed outside the system that runs with the system's identity (signed
  with the phone maker's key, as malware signed with leaked keys was), are
  review points; superuser services join the system-integrity finding. Each
  rule was measured on ordinary phones, where none of them holds: a real
  iPhone on iOS 27, its 494 processes and 8.7 million system log entries,
  gave none.
- **Security updates.** The iPhone's iOS version or the Android phone's
  security patch, compared with Apple's security releases, Google's latest
  bulletin and the phone vulnerabilities CISA lists as exploited. A phone
  behind on updates is a review point, not a sign of spyware.
- **Links and infrastructure.** Look-alike domains in messages and browsing
  history (letters that look the same, such as `lcloud`, and a brand's address
  placed in front of another one, such as `apple.com-id.example`), and hosts on services that spyware without servers of its own
  reports to, checked in with at a steady pace.

- **What spyware did before, generalised.** The investigations below
  describe what each family did on the phone. Each rule checks the behaviour,
  not the family's indicators, so a family nobody has described is caught
  when it works the same way.

  | Published investigation | What the spyware did | What Enigm Scan checks |
  | --- | --- | --- |
  | Pegasus (Amnesty International, 2021) | Named its programs like iOS's own with a letter changed (`launchafd`, `CommsCenterRootHelper`) | Programs in the backup's network records that iOS attributes to no service and that are named like an iOS program without being one |
  | Operation Triangulation (Kaspersky, 2023) | Deleted the iMessage that carried the exploit, then ran as `BackupAgent`, a program iOS no longer has | Attachment folders of Messages emptied just before a program iOS does not have used the network; that program's name |
  | NICKNAME (iVerify, 2025) | Messages folders emptied 20 seconds after a crash of the iMessage service | Attachment folders emptied within three minutes after a crash of a service that reads Messages |
  | FORCEDENTRY (Citizen Lab, 2021) | PDF files with a `.gif` name, so the image decoder opened them | Attachments named as GIF images that are PDF or Photoshop documents |
  | BLASTPASS (Citizen Lab, Project Zero, 2023) | A Wallet pass holding a WebP image | Wallet passes in Messages that hold a WebP image |
  | iShutdown (Kaspersky, 2024), Pegasus | Processes running from `/private/var/db`, `/private/var/tmp` | Programs and libraries running from folders where iOS keeps no code |
  | Exploits generally (Project Zero, Apple) | Injected code; signing checks turned off; failed attempts crash | Code outside every loaded image, signing anomalies, pointer authentication crashes in exposed services |
  | Predator (Cisco Talos, 2023) | Root loader in `/data/local/tmp/wd`; apps hidden from the package list | Root's files in the temporary folder of USB debugging; apps in the system's records missing from the list of installed apps (instant apps excluded); app processes whose user ID belongs to no app in the list nor in the records |
  | Root exploits (Hermit, Chrysaor, Predator) | Root inside an app's process; setuid backdoors | Root processes in an app's sandbox; system processes running programs from writable storage; setuid programs |
  | Triada (Kaspersky, 2025) | A library added to the framework folder of counterfeit phones' firmware | Native libraries in `/system/framework` |
  | NoviSpy (Amnesty International, 2024) | Installed over USB in police custody after turning Play Protect off and allowing restricted settings for accessibility | Play Protect and its check of USB installs; restricted settings allowed for an app from outside the stores, which counts as concealment when Play Protect is off (or, for an app installed over USB, its check of those installs) |
  | Morpheus (Osservatorio Nessuno, 2026) | Turned security apps off | Security apps disabled |
  | Stalkerware and police tools installed by hand | Installed over USB with `adb install -i com.android.vending`, so the app lists the Play Store as its installer | Apps whose records name a store as installer while Android records that a computer started the install (`initiatingPackageName`, Android 11 and later): installed over USB, and counted as concealment. Any other installer named that way does not change that the app came over USB |
  | Droppers generally | A harmless-looking app from an APK file installs the spyware it carries | Apps whose installer did not come from a store itself are judged like apps installed from an APK file |
  | Leaked platform keys (Android, 2022) | Malware signed with phone makers' keys ran as the system | Apps installed outside the system that run with the system's identity |
  | Stalkerware (Echap, Coalition Against Stalkerware) | Kept an icon named like a system service ("Sync service", "System update") and worked unseen after the abuser set it up | Apps from outside the stores that ran in the last two days, or woke the phone about once an hour or more (its alarm statistics), without having been on screen for two weeks or more (Android's usage statistics), which counts as concealment when the name passes for a system service |

- **The order of the evidence.** On an iPhone, a sign in Messages (a crash
  of a service that reads incoming messages, an attachment built for a
  decoder, attachments deleted right after) followed within a week by code
  that iOS does not run is the order of a zero-click attack. Each finding
  that is part of such a sequence names the other, with both times
  (`agent/core/src/sequence.rs`). It explains the findings; it never raises
  their severity.

- **A shared vocabulary.** Each of Scan's own findings names the MITRE
  ATT&CK for Mobile techniques it shows, from what the finding says (no
  launcher icon: T1628.001 Suppress Application Icon; an enabled
  accessibility service: T1453 Abuse Accessibility Features). A technique
  that would be a guess is left out (`agent/core/src/attack.rs`).

## What it cannot see

- **Unknown spyware.** Indicators cover what has been published. Mercenary
  spyware changes its infrastructure often, and public research arrives weeks
  or months after an attack. Behaviour and integrity checks look for what
  spyware has to do whatever its name, and narrow the gap; they do not close
  it. Spyware that keeps within the system's rules, or that has stopped
  running when the sysdiagnose is made, leaves them nothing to see.
- **What the phone does not keep.** A backup does not hold everything on an
  iPhone, and an encrypted backup holds more than an unencrypted one. On
  iOS 26 the shutdown log is rewritten at every restart (iOS 27 keeps
  earlier restarts again, in `shutdown.0.log`); the system log of the deep
  check covers the days it keeps. Without root, an Android phone
  shares only what `adb` and its bug report expose; whether an app's
  restricted settings were allowed is among them on Android 13 and 14 only,
  as later versions keep it in a service that does not report it.
- **A quiet phone.** The network check sees only the traffic of the minutes
  it watches.

A clean report means that none of the known signs were found. No tool can
prove that a phone is not being spied on, and the report says so.

## How we check it

`agent/core/tests/corpus/` holds whole cases, run in CI through the same
analyses the app runs, with the signed indicators the app ships
(`agent/core/tests/corpus.rs`):

- phones with known spyware, which must give the detections they list (a
  Pegasus process in the shutdown log, in the format of iOS 15 to 18 and in
  that of iOS 27, a Predator domain, a stalkerware app, stalkerware renamed
  but signed with its known certificate, a BadBazaar look-alike installed
  from an APK file, Signal rebuilt by someone else, a NoviSpy sample, a file
  Coruna drops, a connection to a spyware server, a hidden app combining
  spyware powers, code injected into the iMessage service, an implant
  started by an app, a jailbroken system volume, an Android implant running
  from the temporary folder of USB debugging and an app process running as
  root, an app signed with a leaked platform key, Pegasus-style program
  names, Triangulation- and NICKNAME-style cleanups of Messages, FORCEDENTRY-
  and BLASTPASS-style attachments, an app hidden from the package list, root's
  files in the temporary folder of USB debugging, Triada-style firmware, a
  NoviSpy-style installation and a program posing as Apple's update service
  without Apple's signature);
- ordinary phones, which must give no finding beyond the ones they list (the
  kernel's line in the shutdown log, two restarts recorded by a real iPhone
  on iOS 27, 107 processes of a real iPhone on iOS 27 with how each was
  signed, started and what it ran, the same iPhone with one frame of
  SpringBoard's stack outside every library as a review point and with frames
  of four daemons inside libraries that only other processes list, and with
  ten frames of eight processes in libraries of the shared cache that no
  process names, a
  stalkerware website named in a chatbot conversation as a review point next
  to Predator links that stay detections, Apple's update
  service running from the
  folder where iOS stages Apple's own services, an Android phone's running
  processes, a developer debugging their app and a phone maker's NFC service
  running as root in a domain of its own, an
  iPhone app signed for development and one pointer authentication crash as
  review points, an ordinary backup's network records and Messages
  attachments, an Android phone's records, temporary folder and Play Protect
  settings, the companies' own domains, manufacturer apps on Samsung and
  Xiaomi phones, Signal installed from its website, a security app's block
  list, a Pegasus domain published in 2018 as a review point, phones up to
  date and behind on security updates).

The same cases also measure how much the analysis finds without any
published indicator, which is what matters for spyware nobody has described
yet: of the 33 cases with spyware, 17 are detected by the app's own analysis,
8 reach a review point and 8 need an indicator. Cases of ordinary phones that
expect a review point (behind on updates, a developer's app) are listed apart
and not counted. A test keeps the first group from shrinking
(`tests/corpus/coverage.json`) and writes the table to
`agent/core/target/corpus-coverage.md`.

Every false alarm we correct becomes a case, so it cannot come back. The
corpus is synthetic: it shows that the analysis handles these situations, not
how much spyware is detected on real phones, which needs real devices and
real samples.

How fast the indicator scan reads a copy is measured by hand with
`cargo test --release --locked --test performance -- --ignored --nocapture`
in `agent/core`: a synthetic copy shaped like an iPhone backup (20,000 files,
512 MB by default, `ENIGM_PERF_FILES` and `ENIGM_PERF_MB` to change it) is
scanned with the shipped indicators. With version 2026120901 on an ordinary
workstation it ran at about 37,000 files and 950 MB a second with the copy
in the disk cache; a change that slows it down shows there first.

The parsers of data that comes from the phone are also fuzzed
(`agent/core/tests/fuzz.rs`): valid samples are corrupted in thousands of
ways and no parser may panic or run away. CI runs a short pass; a long one
runs locally with `ENIGM_FUZZ_ITERATIONS=2000000 cargo test --release --test fuzz`
in `agent/core`.

## Helping

- A finding that looks wrong: open a
  [false positive issue](https://github.com/enigm-llc/enigm-scan/issues/new?template=false-positive.yml),
  with the finding's title and the kind of evidence, never the report itself.
- Indicators that a public report publishes: open an
  [indicators issue](https://github.com/enigm-llc/enigm-scan/issues/new?template=indicators.yml).
  A maintainer checks each one against the report before it goes into a
  signed release.
- If you think a phone is really targeted, contact a help line such as
  [Access Now's Digital Security Helpline](https://www.accessnow.org/help/).
