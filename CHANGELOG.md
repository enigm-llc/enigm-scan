# Changelog

## 1.3.3

- Security: the app never follows a link that a confined helper left in the
  scan's folder when it writes there. Since 1.3.1 this held for one of its
  files; now it holds for all of them, and for the network capture it reads.
- Report, iPhone: when the phone's diagnostics are not there after the copy, or
  are not in a folder the app accepts, the report says that they were not read.

## 1.3.2 — 23 December 2026

More evidence is read, less is taken for spyware by mistake, and the report
says plainly what it could not check.

- Indicators: the TZRat, GhostBroker and DarkSwordBroker spyware. The app also
  knows iOS 27.3.1 and 18.7.13.
- Known spyware servers are found however they are written (with a port or a
  path, inside another link, in the JSON that iPhone apps write), in text files
  of any size, and in all the text of the Android bug report: its logs and
  crash dumps were not searched for them before.
- iPhone, deep check: when the phone's diagnostic files cannot be read, or the
  ones it was asked for are not there at the end, the report says so. Before,
  it said that the phone had none, and an old one could be taken for the new.
- iPhone, deep check: a program is judged by the path the system gives for
  it, not only by the name it shows in the process list. iOS's reports on
  programs that use the phone heavily are read too.
- iPhone: findings from messages, browsing history and network records carry
  their date.
- Android: opening an app no longer covers that it recorded sound or video
  unseen; an app installed by another one that did not come from a store, or
  over USB under another app's name, is judged as what it is.
- Android: an app installed only in a work profile or Secure Folder is no
  longer taken for a hidden one, and on Android 9 apps in daily use are no
  longer said to have never been on screen.
- iPhone: a version of iOS newer than the app's indicators is no longer said
  to be out of support.
- Links: `lcloud`, `linkedln` and addresses such as `apple.com-id.example` in
  messages are recognised as imitations. Turkish names with a dotless i are not.
- Network: repeated connections to an address that never had a name are
  reported also when they are plain HTTP.
- Report: a finding seen twice no longer makes the app discard the whole
  result, nor does an Android app from outside the stores whose signing
  certificate could not be read.
- Report: the verdict says that nothing was found only when the forensic
  engine read the phone's data and compared it. When it could not run, read
  nothing or lost more than it read, the verdict says there is not enough data,
  and the PDF says when some checks could not be run. Checks that were cut
  short, such as a bug report with a damaged list of files, are no longer shown
  as complete.
- Report: the forensic engine's messages are shown in the app's six languages.
- iPhone: when the passcode prompt goes unanswered and the copy starts again
  with the network check on, the scan no longer fails at the end. Cancelling
  revokes the pairing made for the scan.
- Windows: an Android command whose answer filled its last USB packet no longer
  waits until its time limit.
- Android: after unplugging the phone, "Try again" searches for it again.
- Closing the app during the scan of a very full phone waits, out of sight,
  until its copy has been deleted.
- An encrypted iPhone copy that does not fit in the free space says so, instead
  of asking to check the password. Saving the report never replaces another
  file without asking.

## 1.3.1 — 21 December 2026

A security update: the forensic engine no longer starts another program to
read a damaged iPhone database, the app keeps its working folders to itself,
and on Windows it reads Android phones without an ADB server.

- Security: MVT 2026.12.17 (GHSA-x4x2-5vgm-6p38). MVT no longer opens a
  damaged iPhone database with the `sqlite3` command-line program, which a
  crafted backup could use to run code on the computer. A damaged database is
  now a check that could not run, and the report says so.
- Security: the folders that hold a scan are private to the person using the
  computer, folders left by an interrupted scan are removed at the next start,
  and the iPhone helper's links are never followed.
- Security, Windows: the app reads an Android phone over USB itself, without
  an ADB server, so no local ADB port is opened. While a scan runs, the app
  holds the phone's ADB USB interface for its own use alone and stops if
  another program has it. The Windows package no longer includes adb. For
  now only a phone on the WinUSB driver that Windows installs by itself
  (WinUSB with `winusb.inf`) is used. A phone on another driver is not, and
  the app says so: Samsung phones with Samsung's driver, and phones on
  Google's USB driver (installed with Android Studio, for instance). These
  can be scanned from a Mac or a Linux computer.
- Engine: the file walk and strict JSON reads stay within their limits on very
  large copies.
- App: the output kept from each tool and phone command grows from 1 MiB to
  16 MiB.
- App: when an Android is unplugged during its copy, the message says so,
  and the unplugged cable on the phone drawing is shown in red.
- Report: a link to a host one company runs for another of its brands,
  such as YouTube's service on `youtubei.googleapis.com`, is no longer
  reported as imitating that brand.
- Windows: before an iPhone scan, the app says when Apple Devices is missing
  and how to install it.
- Indicators: UltraMob, published by Osservatorio Nessuno and listed by the MVT
  project.
- Indicators: release 2026122001, which knows iOS 27.3 (14 December 2026)
  and the KEV catalog of 18 December 2026 when it says whether a phone is
  behind on security updates.
- Dependencies: serde 1.0.230, walkdir 3.1.1, windows-sys 0.101, vite 8.4.2.

## 1.3.0 — 10 December 2026

Scan finds more spyware that no published indicator names yet, by what it
does on the phone, and the report says more plainly what it found.

- Android: apps that work without being seen. An app with a system-like
  name that keeps running in the background while it has not been on screen
  for weeks, or that wakes the phone about every hour, is weighed like a
  hidden icon. The phone's yearly usage statistics and its alarm records are
  read for this, over USB and without root.
- Android: apps installed from a computer over USB that name an app store
  as their installer, and app processes running under an app that is not in
  the list of installed apps, are signs of concealment.
- Android: apps that take the phone's calls. Being the default phone app or
  screening calls counts as special access, like being the default SMS app.
- iPhone: a sign in Messages followed within a week by code that iOS does
  not run is reported as the sequence of a zero-click attack.
- Report: the verdict says "We found traces of known spyware" when a signed
  indicator matched and "We found signs of spyware" when only Scan's own
  analysis found them. Each of Scan's own findings lists its MITRE ATT&CK
  techniques.
- Report: a network observation that saw no traffic, because the phone had
  no connection, is reported as such and counts as partial coverage. The
  network is observed for up to 2 hours while the copy runs, as the report
  now says.
- Report: on Android, a reminder to turn USB debugging off after the scan.
- iPhone: a configuration profile that installs a person's own certificate
  with its issuer's intermediate authority, as national identity
  certificates do, is no longer reported: only a root certificate can read
  secure connections.
- iPhone: the deep check waits for a phone that locked itself while the
  person reached for the buttons, and asks to unlock it, instead of failing.
- iPhone: with the phone prepared before Start, the copy screen shows as
  soon as Start is pressed, and the passcode prompt follows it, instead of a
  few seconds of a generic screen.
- Report: a check that could not run says why in words, never with an
  internal code, and what to do when there is something to do.
- Indicators 2026121001: 12,466, with Candiru's servers from Citizen Lab's
  AdFection report and the server a Graphite-infected iPhone contacted.
  Indicators found to be false positives stay out of every later release.

## 1.2.0 — 7 December 2026

The programs that talk to the phone are more isolated, the engine is ready
for the largest phones, and one more false alarm from a real iPhone is gone.

- iPhone: a frame inside the region iOS reserves for its shared cache is
  Apple's code, even when spindump names no library there. iOS keeps that
  region (from 0x180000000, 6 GB since iOS 17.4) the same in every process
  and maps nothing of a process's own inside it, so code an attack brings
  lies outside it. A real iPhone on iOS 26.5 showed ten such frames in eight
  of Apple's processes, some a few kilobytes apart in different processes,
  and two were reported as injected code.
- Phones of up to 2 TB: a full one has about 6 million files in its backup
  and takes about two days to copy over USB. The app now allows 10 million
  files, 72 hours for the iPhone backup and 24 hours to decrypt, analyse and
  scan it, and reads MVT's records as a stream instead of whole files.
- Android: the app's private ADB server listens on a socket only you can
  open (macOS, Linux) instead of a port any program on the computer could
  reach; Windows keeps the port. Copies stop at a size limit and leave free
  disk space.
- Linux: the programs that read the phone see only their own process
  information, and the iPhone's USB connections are opened by the app.
- iPhone: the sysdiagnose is unpacked in a separate process and kept only
  when that process succeeds. Its limits sit far above any real one (8 GB
  archives, an hour to copy and to unpack), and its internal headers are
  checked before they are read, so a damaged archive cannot fill the
  computer's memory.
- The engine reads phone data within limits everywhere: an app's signature
  files, the file scan's matches, the files the tools write and the
  shutdown log.
- Android: when another ADB server runs on the computer (Android Studio's,
  or one started in a terminal), it takes the phone and the search cannot
  see it; the app now says so and how to stop it, instead of "not found".
- Desktop: links open in the browser only to Enigm's own sites and this
  repository.
- Windows: the app and every program it ships are signed by Enigm, LLC
  with Microsoft's Artifact Signing, so Windows shows who published it.
- Updated Vite, Lucide, Tauri, the Linux file dialog (rfd) and serde_json
  (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

## 1.1.4 — 5 December 2026

Two more false alarms from a real iPhone report, and the same kind looked for
across the whole engine.

- iPhone: a stalkerware website named only in what was written or read in an
  app (a chatbot conversation, a note, a page kept in a cache) or in a message
  is a point to review, not a detection: someone asked about it, which
  installs nothing. It was reported on a real iPhone, where the name of a
  stalkerware product appeared in a ChatGPT conversation. The same name in an
  app's settings or a connection stays a detection, and so does a mercenary
  spyware link anywhere, since that is how such spyware is delivered.
- iPhone: a frame of an Apple process inside a system library that another
  process of the same phone lists is Apple's code, not code outside every
  library. iOS shares its libraries between processes and a process does not
  always list each one it runs; it was reported on a real iPhone on iOS 26.5
  in seven of Apple's services.
- Windows: a finding in an iPhone backup names the app and file it was
  found in, as on macOS and Linux, instead of the backup's coded file name.

## 1.1.3 — 1 December 2026

Fewer false alarms from our own rules, after a review of every one of them.

- iPhone: a single frame of an Apple process outside every library it had
  loaded is a point to review with low confidence, not a detection. It was
  reported on a real iPhone in SpringBoard, which handles the buttons that
  start the sysdiagnose and can be caught mid-way: one step of its stack walk
  went astray. Code outside the libraries is a detection when it shows at two
  addresses or more, and the finding now names them. Addresses that cannot
  hold an instruction (misaligned, or a pointer still carrying its signature
  bits) are no longer counted.
- iPhone: a program started by an app is no longer reported when the "app"
  was started after it, which means another process reused the ID of the one
  that really started it. A process still starting or ending, which has no
  signature flags yet, is no longer judged in the folder where iOS stages
  Apple's services.
- iPhone: only an attachment named as a GIF image that is a PDF or Photoshop
  document is a detection, as FORCEDENTRY sent them; a document named as
  another kind of image is most often a file named carelessly. A program
  named like an iOS one and Messages attachment folders emptied next to a
  crash are review points, now shown with medium severity instead of high.
- Android: root inside an app's sandbox counts Android's own app domains
  only, not a phone maker's domain whose name starts the same way (such as
  an NFC service of its own). A developer debugging their own app from
  Android Studio (lldb-server through run-as) is the app's business, not a
  system process running from an app's folder. Instant apps are no longer
  taken for apps hidden from the list. In the temporary folder of USB
  debugging, only root's files are a detection; makers' tools write there as
  other system users. An app running with the system's identity is a review
  point shown with medium severity.

## 1.1.2 — 30 November 2026

- New Enigm Scan mark: the Enigm symbol inside a hexagon, its upper-right
  piece drawn out through the hexagon. It is the app icon on macOS,
  Windows and Linux, each in its own system's shape, and the mark on the
  welcome and update screens.
- While the phone is copied and while it is analysed, the line under the
  steps says now and then how long the step has left: from the phone's own
  copy percentage, then from the analysis modules done out of the total.
  Nothing is kept from earlier scans.
- While a phone is analysed, the number of checks goes up as each stage
  finishes. It used to stay at 1 until the end.
- curve25519-dalek updated to 5.1.0 (RUSTSEC-2026-0620).

## 1.1.1 — 29 November 2026

- iPhone: fewer false alarms from the new rules, found on a real iPhone on
  iOS 27.2.1. Apple's update service, which iOS runs from the folder where
  it stages Apple's own services, is no longer reported as a process or a
  library in an unusual folder; a program there without Apple's system
  signature is now a detection of its own. A program is no longer counted
  again as a library it loaded. The services that record the sysdiagnose
  itself (tailspind, spindump) are no longer read as running injected code.
- Configuration profiles: a certificate is described as able to decrypt
  secure connections only once it is a certificate authority turned on in
  Certificate Trust Settings, as iOS requires, and the whole finding is
  translated. Install dates read as times (2026-04-15T06:20:02Z).
- Android: an app of the phone's own system that only shares its name with
  published spyware is a point to review, not a detection; spyware copies
  the names of system components, and phone makers' components can bear
  the very name it copied. A matching file or certificate stays a
  detection. Apps archived by Android 15 and later, and records without
  code on the phone, are no longer taken for hidden apps.
- A stalkerware or monitoring product's website kept only in the browser's
  history is a point to review: visiting a website installs nothing, and it
  may be someone researching such products. Its servers in connections or
  apps, and any mercenary spyware domain, stay detections.
- Links: punctuation after a link (`https://apis.google.com;` pasted from a
  web page's header) is no longer read as part of its domain, which made
  Google's own domains look like imitations. Links to the addresses of the
  large public DNS services (1.1.1.1, 8.8.8.8, 9.9.9.9 and others) are not
  reported as bare IP links.
- The address of a monitoring service (parental control, location sharing)
  found in a file's text is no longer a point to review: other apps carry
  these addresses (Microsoft's apps name Family Safety's sign-in service).
  The monitoring app is still found by its identifier, and its traffic by
  the network checks.
- Reports: every finding about an Android app says when the app was first
  installed; MVT's findings read as their message, the value that matched
  and the spyware family, without MVT's raw data; without the deep check,
  the iPhone checks that need it (running processes, code integrity, the
  system volume, the system log) are listed as skipped with the reason,
  instead of being left out.
- Reports: dates in the evidence read like the event date (19 November
  2026 at 4:12, in this computer's time zone; an Android phone's own clock
  as it was), and the points to review advise in proportion: an iOS-like
  program name, a modified system or an app signed for development ask for
  an expert's review, not for treating the phone as compromised. Calendar
  dates (an indicator's publication, the app's release date) no longer
  shift by a day east or west of Europe.
- Android: when the list of installed apps the phone gives is cut short,
  the apps missing from it are no longer each reported as hidden: the
  check says the list looked incomplete.
- Reports: MVT's own messages (an app not from the App Store, a crash,
  an accessibility service, a system partition mounted read-write and
  others) are translated, and a translated phrase is never replaced inside
  a name, path or identifier any more (com.apple.contacts stays as it is).
- Reports: every sentence the engines write is translated, the
  recommendation for monitoring apps and the private DNS warning among
  them; a test now fails if one is not. MVT's checks have precise names
  (Calls, Chrome website icons) and a skipped one says why: Apple keeps
  calls only in encrypted copies, a browser that is not installed has no
  history.
- The same published indicator found in several files, or by several of
  MVT's modules, is one finding that says how many more times it was seen,
  not one finding per file or module. A website visit and the same domain
  among the phone's connections stay apart.
- Android: apps from F-Droid and its clients, Aurora Store and Honor's
  store count as installed from a store, as Google Play's do; free-software
  users no longer get their apps listed as installed from outside the stores.
- Links: more of the brands' own domains are recognised (Apple's apple.co
  short links, googlemail.com, microsoft365.com, Samsung's Knox and cloud
  services, TikTok's), so they are not taken for imitations.
- iPhone: a finding in a file of the backup names the app and the file's
  path (AppDomain-com.example.app/Library/…) instead of the backup's hashed
  file name.
- Network: Telegram, which connects to its data centres by address on
  purpose, and the large public DNS services are no longer reported as
  addresses contacted at a steady pace without a name.
- iPhone: the network is observed for as long as the copy runs, up to two
  hours, instead of fifteen minutes at most: spyware reports to its servers
  at intervals, so a long copy now sees more of them.

## 1.1.0 — 29 November 2026

- Windows: the app finds the phone again on Windows 11. The programs that
  copy the phone opened a console window each, which Windows 11 handed to
  the Terminal, and the Terminal could not start them, so the phone search
  failed. They now start without a window.
- The programs that read the phone's data run isolated. On Linux and macOS,
  MVT reaches no network and no file outside the scan folder, the iPhone
  transport only Apple's USB multiplexer, adb only USB devices and its own
  local port. On Windows MVT runs in an AppContainer with no network and only
  the scan folder; the programs that copy the phone over USB cannot be
  isolated there. The report says how the engines ran.
- What spyware did before becomes rules that do not need its indicators.
  iPhone backup: programs that used the network named like an iOS program
  without being one, as Pegasus named its own (`launchafd`), or that iOS no
  longer has, as Operation Triangulation ran as `BackupAgent`; Messages
  attachment folders emptied right after a crash of the service that read
  them (NICKNAME) or just before such a program used the network
  (Triangulation); attachments named as images that are PDF or Photoshop
  documents (FORCEDENTRY) and Wallet passes holding a WebP image
  (BLASTPASS). Android: apps in the system's records missing from the list
  of installed apps and root's files in the temporary folder of USB
  debugging (Predator), native libraries added to the framework folders of
  the firmware (Triada), setuid programs on the system partitions, Google
  Play Protect turned off and security apps disabled (NoviSpy, Morpheus);
  an app from outside the stores whose restricted settings were allowed
  while Play Protect was off is weighed as concealing itself.
- Spyware nobody has described yet still has to run somewhere: Enigm Scan
  now checks the rules the phone's own system sets on how code runs, with no
  indicator needed. iPhone, with the deep check: how each running process
  was signed and which process started it, the code each was running and the
  libraries it had loaded, and the mount of the system volume, read from the
  sysdiagnose. Code running outside every program and library an Apple
  process loaded, a library from a folder where iOS keeps no code, a program
  started by an app, signing turned off and an app carrying the signature of
  Apple's own system are detections; an app signed for development and a
  pointer authentication crash in a service that handles what others send
  are points to review; an unsealed system volume joins the jailbreak
  finding. Android: the running processes, read without root: root inside an
  app's sandbox and system processes running programs from writable storage
  are detections; programs copied over USB debugging and apps that run with
  the system's identity (a leaked platform key) are points to review. On a
  real iPhone on iOS 27 none of the rules gave a finding.
- Android: the signing certificate of each app installed from outside a store
  is read from its APK (copied over USB and deleted at once; store and
  pre-installed apps are not read). Stalkerware renamed to look harmless is
  recognised by its certificate (the 486 certificates Echap publishes are
  now used), and a copy of an app whose developer publishes its certificates
  (Signal, to begin with) signed by someone else is reported as rebuilt;
  one signed by its developer is no longer listed among apps installed from
  outside a store.
- iPhone: with the deep check, the system log of the sysdiagnose is read too.
  It keeps days of entries, each naming the program that wrote it, and makes
  up for the shutdown log iOS 26 rewrites at every restart. Only which
  programs ran, from where and when is read, never the messages, and the log
  is deleted once read.
- iPhone on iOS 27: the shutdown log, now named `shutdown.0.log` and with the
  UUID of each program's binary after its path, is read again. Before, the
  deep check found no shutdown log on iOS 27, and process names could not
  have matched the indicators.
- Severity follows the kind of evidence: file hashes, signing certificates
  and app identifiers are high. A spyware domain or address published years
  ago is now a point to review with its date, not a detection: it may belong
  to someone else today.
- Findings about the same app or process are shown together in the report
  and the PDF, led by the strongest.
- Counts in the report agree in every language when there is only one
  ("1 app sent data", not "1 apps"), and the PDF cards no longer carry a
  number before their tags.
- The report says whether the phone is behind on the security updates Apple
  or Google have published, and how many vulnerabilities attackers exploit
  were fixed since (CISA's Known Exploited Vulnerabilities). It is a point to
  review, not a sign of spyware.
- Android: every APK of an app is compared with the indicators, the parts of
  split apps too, and recording the screen or drawing over other apps while
  out of sight counts in the behaviour check.
- Indicators: Volexity's (BADBAZAAR, BADSOLAR, BADSIGNAL, LightSpy servers)
  and Cisco Talos's (Arid Viper, Predator, GravityRAT) phone spyware
  indicators are added; file-name indicators are matched against the files of
  the iPhone backup; Echap's indicators, which carry no publication date, are
  no longer taken for recent ones, and Amnesty's 2021 Pegasus indicators take
  the date of the investigation.
- The indicators are published in a new schema with the new kinds; apps
  before 1.1 keep receiving the same release without them.
- iPhone: a copy no longer stops with FileExistsError when the phone asks
  for a folder to be copied onto one it made earlier in the backup (seen
  when an iOS update was started during the copy), or when the copy is
  retried after an unanswered passcode prompt. A copy cut short by a
  restart or an update says so, and asks to wait for the update to finish.
- Failures show their explanation only: the diagnostic code under them is
  gone. An error that explains why the app went back to a step, or why it
  cannot go on, now stays at the top of the window until the person
  searches, starts, retries or leaves the screen; passing messages still
  leave on their own.
- Countdowns show hours past an hour ("1:02:05", not "62:05").
- Every message at the top of the window fits on one line, in all six
  languages: each says in one sentence what happened and what to do.
- MVT 2026.11.23.
- The parsers of the data that comes from the phone are fuzzed; two damaged
  inputs that could stop the analysis (a malformed shutdown.log line, a
  non-ASCII field in Android's connection list) are now skipped.

## 1.0.5 — 28 November 2026

- The copy of the phone stays out of the computer's backups and search
  indexes: Time Machine and Spotlight on macOS, the search index on Windows,
  and backup tools that honour CACHEDIR.TAG on every system.
- Each part of the copy is deleted as soon as it has been analysed (the
  phone's data once every check has read it, the network capture once it has
  been analysed) instead of at the end, so less is left on the disk if the
  computer stops mid-scan. An encrypted copy is deleted as soon as it has
  been opened.
- The window no longer freezes for a moment right after opening: the check
  of the analysis engines runs in the background as soon as the app starts,
  once, instead of on the window's own thread each time it was asked.
- iPhone: the kernel's own line in shutdown.log (process 0, shown as
  `/kernel/` followed by its identifier) is no longer reported as a process
  in an unrecognised folder. Any other process with such a path still is.
- The app also trusts a reserve key for the signed indicators, kept offline
  apart from the signing key, so losing the signing key would not stop
  installed apps from receiving new indicators.
- Fewer false alarms, from a review of every rule of our own:
  - Links: Telegram's own telegra.ph, Apple's and Google's country sites
    (icloud.com.cn), google.org and PayPal's and Amazon's own domains are
    no longer taken for imitations, nor are ordinary words one letter away
    from a brand ("telegraf", "applied").
  - Network: Apple's own addresses (17.0.0.0/8) are no longer listed as
    destinations contacted at a steady pace without a name; they are still
    compared with the indicators.
  - Android: a manufacturer's app installed by that manufacturer (Samsung
    Smart Switch restoring the owner's apps, Xiaomi updating its own) no
    longer counts as imitating a system component; Xiaomi's installer is
    recognised as installing an APK file; a removed proxy (`:0`) is no
    longer reported as set.
  - A file listing many known spyware addresses, such as a security app's
    block list, is one review point instead of one finding per address.

## 1.0.4 — 28 November 2026

- The report's duration and start time cover the whole scan, from the
  moment you start it (connecting, the passcode, the copy and the
  analysis), not only the analysis at the end. A scan of over an hour no
  longer shows a few minutes.
- The drawn phone stays and only what it shows changes: each screen (the
  copy, the passcode, the buttons to press for the deep check) and each note
  beside it gives way to the next: the old one leaves quickly while the new
  one arrives, never blinking empty and hardly ever showing both.
  On step 1 the switch between iPhone and Android takes the same time.
- The words on the left (titles, the line under them, the card and the
  report's verdict) simply fade in, without rising.

## 1.0.3 — 27 November 2026

- The line under the title looks the same on every step: when the phone
  asks for its passcode it is written like the line that explains the copy.
- Every step keeps the same distances between the steps, the title, the
  line under it and what follows (the options, the button or the progress
  card), before the scan and during it.
- On macOS, a scrolled page no longer shows through under the window's
  buttons: their strip takes the window's colour and the page fades out
  below it, over a taller band.

## 1.0.2 — 27 November 2026

- Android shows its extraction percentage as the phone gathers its data,
  instead of jumping to 100 % at the end. The app now asks the phone for its
  bug report directly and follows its progress, then copies it and deletes
  it from the phone, where ADB's own bug report used to leave it. Phones
  without that tool (before Android 7) are copied as before.
- The figures beside the phone no longer jump: they sit together, centred
  on the phone; each new one arrives last while the others move up to make
  room, and their numbers count up to each new value the phone reports.
- Everything that appears in the window fades in the same way and over the
  same time, and everything that moves slides over one shared time.
- No progress bar on the drawn iPhone's screen: the percentage is beside the
  phone, as on Android.
- The "Recommended" badge has room above and below its word on every
  system.
- On macOS, a page scrolled up fades out under the window's buttons instead
  of ending in a hard line.
- The report names the app's own analysis "enigm-scan" among its engines,
  written like the others.
- Nothing jumps while you go through the steps: the words, the steps and the
  buttons slide into place when a line comes or goes, and the notes beside
  the phone and the scanning line fade in, and the network waves fade out.
- Every title and line on the left arrives the same way on every step,
  as the report's verdict does.
- When nothing known is found, the drawn phone says "Scan complete" instead
  of repeating the title beside it.
- What remained of the old connector is gone: the website no longer allows
  a local connection, the indicator bundle for apps older than 0.7 is no
  longer published, and unused code (importing a network capture file,
  unused texts and styles) has been removed.

## 1.0.1 — 27 November 2026

- Beside the phone, the same figures in the same order on iPhone and
  Android, at most five: extracted, copied, photos and videos skipped or
  apps checked, network observed or connections checked, and time. On
  Android the extraction percentage comes from the phone as it gathers its
  data. During the analysis: indicators, files, checks, connections and
  time.
- The card under the steps says the step being done, on one line: from
  "Extracting data" and "Extraction complete" to "Watching the network" or
  "Checking apps" and "Checking connections", "Waiting for diagnostics",
  then "Comparing indicators", "Checking the system", "Analyzing the
  network" and "Preparing the report". An iPhone at 100 % now says it is
  watching the network instead of seeming stuck.
- The iPhone's passcode prompt no longer flashes right after the copy
  screen, and asking for it no longer takes the steps back to Connect.
- Moving from the phone step to the copy, and from the analysis to the
  report, keeps the phone in place; only the words arrive. The report's
  phone has the size and place it had during the analysis.
- The notes beside the phone end at the page margin, as far from the right
  edge as the words are from the left.
- The window is never narrower than 1100 x 600, where every screen shows
  everything, and on a small screen (such as a laptop at 1920 x 1080 and
  150 %) it opens as large as fits.
- A scan resumed after the window reloads keeps the phone being scanned.

## 1.0.0 — 27 November 2026

- The Mac packages are signed by Enigm and notarized by Apple, so they open
  without a warning. Release builds sign the bundled engines before the app is
  compiled, so the app still checks every engine against its own hashes.
- Closing the app during a scan waits for the copy of the phone to be
  deleted before it quits, instead of leaving it for the next start.
- The app's two requests at start name its version and kind of system, the
  same text for every copy, so the download server can count anonymously
  which versions are in use. Website visits are counted the same way, by
  page and country; nothing identifies a person. See
  [STATISTICS.md](docs/STATISTICS.md).
- When a newer version is published on the website, the app says so at
  start, in place of the welcome screen, with a button to its download page.
  It never downloads or installs anything itself.
- A deeper network check. On iPhone the traffic is watched while the copy
  runs (at least 2 minutes, up to 15), keeps only the headers and what the
  analysis reads of each packet (up to 256 MB, millions of packets, so
  downloads no longer cut it short), resumes if the phone ends it early,
  and the report says how long it lasted and why it ended. The servers that
  encrypted connections announce, and the hosts of unencrypted requests, are
  compared with the indicators too, so encrypted DNS no longer hides them;
  connections repeated at a steady pace to an address never looked up by
  name are points to review; and the report
  says when encrypted DNS or iCloud Private Relay hide the lookups. On
  Android, apps installed outside the stores or acting like spyware that send
  a lot of data in the background are points to review.
- Spyware without servers of its own is found by where it reports: services
  that keep what is sent to them, web traffic through tunnels that expose a
  computer to the internet, and dynamic DNS names the phone checks in with at
  a steady pace, as remote access tools do. Home servers, smart homes and game
  servers on those services are not reported. A link to one in a message is
  a point to review, and an Android proxy on one is reported as high.
- On iPhone, the deep check also reads the processes running when the
  sysdiagnose was created, so spyware running from folders where iOS never
  runs code is found even if it never delayed a reboot or crashed. A
  jailbroken iPhone is reported, as a rooted Android phone is.
- On Android, an app installed from a computer over USB (ADB), as police
  and border spyware is, with its icon hidden and special access, is shown
  as spyware behaviour, and so is a hidden app following the location in the
  background.
- Fewer false alarms: genuine Google, Huawei and Honor apps installed from an
  APK file no longer count as imitating the system; Apple's own programs that
  share a name with a spyware process are recognised by where they run; iOS
  update components and TestFlight betas are not points to review; phones
  that leave the factory signed with test keys are a low point to review.
- iPhone's Lockdown Mode is reported as a check, on or off, and is no longer
  shown as a point to review: it is Apple's strongest protection against
  spyware, not a sign of it. Configuration profiles being installed or
  removed are routine too; the profiles themselves are still checked.
- Evidence of suspicious links, iPhone processes and app behaviour is shown
  in the report's language.
- More indicators: Amnesty's investigations into Pegasus (2018 and 2019),
  FinSpy and Donot Team's Android spyware, and the mobile spyware domains
  detected by Emerging Threats Open (APT-C-23, Bahamut, RealRAT,
  PhantomLance and others). A value published by several sources now gives
  one finding, not several. Signed release 2026112601 has 11,669
  indicators.
- Apple's own notice of a mercenary spyware attack, received in Messages, is
  a critical detection instead of a point to review.
- Each indicator match has its own confidence: exact traces (file hashes,
  signing certificates, app and profile identifiers) are high; domains and
  above all IP addresses lose confidence with age, and an old one says it may
  belong to someone else today.
- Indicators on the most visited domains are reviewed by hand before each
  release: an analytics service used by thousands of apps and the shared
  servers of a software maker no longer count as stalkerware, and FindMyKids,
  sold in the app stores, is a monitoring app to review.
- The app trusts a list of signing keys, so the key that signs the
  indicators can move to an isolated computer or a hardware module without
  leaving anyone without updates, and a release can be signed away from the
  computer that prepares it.
- The PDF report says what to do now, in order, based on what was found:
  keeping the phone for an expert, safety first with stalkerware, Lockdown
  Mode, removing unknown profiles. It is left out when nothing was found.
- Enigm's own app, VPN and DNS are not points to review: the Enigm app from
  a store or Enigm OS, Enigm OS's private DNS, and traffic carried by a
  WireGuard VPN, which the report explains instead of reporting nothing.
- Android, as on iPhone: its connections check starts off, the waves show
  during its copy when it is on, and the copy shows how many MB have been
  copied so far.
- Windows open as soon as their page is ready, instead of after a few
  seconds on macOS; About opens again at once, and its icon has no square
  around it.
- The closing invitation's title is "Protect your conversations" and its
  button "Meet Enigm".
- Messages at the top use one colour for their words, icon and border.
- The line under "Find my phone" while it searches is gone; the spinning
  button says it.

## 0.7.3 — 26 November 2026

- Windows open directly in the system's light or dark appearance, without
  a white frame first, including About.
- The Android guide shows USB debugging being switched on, with room
  around the back arrow.
- A search that finds no phone also says so in a message at the top.
- The text keeps its full width on every step; the phone sits further
  right instead.
- The report's first screen fills the window on every system, so the
  summary starts just below it, where the arrow points, and the result sits
  in the middle of the window.
- The phone itself is centred in the window on every step; its cable and
  the network waves hang outside that measure.
- The report's severity tile keeps its bar without findings, empty, with
  "None detected" under it. The arrow to the details is a gentle double
  arrow under "See details".
- On the drawn phone of a report with findings, each cell takes its
  severity's colour and their glows blend together. It lights at most three,
  the most severe, from top to bottom, each saying in a word what it is
  about (App, File, Domain…).
- The progress card's Pause and Cancel are round icon buttons, and what the
  card says fits on one line in every language.
- The closing invitation presents Enigm as protection for messages and
  calls against spyware, and opens enigm.io.

## 0.7.2 — 26 November 2026

- iPhone "Trust" moves to the search step, as Android's USB debugging: the
  iPhone found asks for it, with its passcode, before "All set", which only
  appears once the phone trusts the computer.
- iPhone deep check, prepared on the ready step: ticking it shows the three
  buttons to press, and "Start scan" waits until the phone confirms the
  sysdiagnose. Without the deep check it starts at once.
- When an Android phone does not allow USB debugging in time, the app shows
  it as a refused "Trust" on iPhone: a short message, the phone without
  authorization and what to check.
- If the phone refused "Trust", the checks beside it say to unplug the
  cable and plug it back in, instead of "Enigm Scan open on your computer".
- With "Also check its connections" ticked, on iPhone and Android, quiet
  green waves leave the top of the drawn phone; they stay while the
  connections are observed during the copy.
- The app calls the copy step "Extract", and leaves more room between the
  text and the phone.
- Messages appear at the top of the window and leave on their own: red for
  errors, green for success, neutral otherwise.
- Cancelling a scan resets the app and deletes everything it had copied,
  without a "Scan cancelled" notice.
- On macOS the window's title bar blends into the app, and windows no longer
  flash white while they open.
- About shows the app's name in its colour; Help holds only Documentation.
- The closing invitation shows the full Enigm logo and closes with its round
  button or "Try Enigm".
- A finished report hints that it continues below.

## 0.7.1 — 26 November 2026

- Starting a scan no longer freezes the app on macOS. The second consent
  question is gone: the checkbox before searching already confirms that the
  phone is yours or that you have its owner's permission.
- "About Enigm Scan" opens a window laid out like the system's own: the app
  icon, the version, the release date and the copyright.
- Help also opens the documentation.
- Desktop type sizes throughout the app, and a window that opens at 1120 by
  740, the size its content needs.
- The app looks native on each system: the system's typeface (San Francisco,
  Segoe UI, the desktop's font on Linux) and its window greys in light and
  dark, instead of the website's near-black. The app icon is drawn at twice
  its previous resolution.
- Buttons keep their colours under the pointer, and disabled buttons no
  longer react to it.
- The executable and the downloads are named enigm-scan.
- The drawn phone shows "Connected to your computer" without a green dot.
- The website: the questions on How it works have their design back, the
  download page starts with "First, the app", the laptop shows the real app
  icon, and the first visit downloads about 350 kB less.

## 0.7.0 — 26 November 2026

The whole scan now happens in the desktop app. The website explains Enigm
Scan and offers the downloads; it no longer connects to the app.

- One app window for the whole scan: connect, choose options, copy, analyse
  and read the report, with no page chrome. The app follows the system's
  language and appearance; on macOS its menu (About, Help, Quit) is in the
  system's menu bar.
- A new app icon, the Enigm symbol on a radar, and a
  welcome screen with one button to start scanning a phone.
- Closing the app deletes the report and the temporary copy, then shows the
  Enigm invitation, which no longer appears inside the report.
- The app no longer opens a local port for the browser, and links open in the
  system browser.
- iPhone deep check: chosen before the scan. After "Trust", the copy waits
  until the phone confirms that the sysdiagnose has started (or you continue
  without it), so a short copy no longer leaves too little time.
- Android: reading the open connections is now an option, on by default, like
  the network check on iPhone.
- Reports are saved with their date and time in the file name.
- Temporary folders are locked while in use and removed at exit, or at the next
  start if the app was killed.
- The app starts correctly when its path goes through a symbolic link (for
  example a disk image mounted under /tmp on macOS).

## 0.6 — November 2026

Earlier test releases, used from the browser together with a small local app:
iPhone and Android acquisition over USB, MVT analysis, signed indicators,
Android behaviour analysis, iPhone crash reports and shutdown log, the optional
iPhone network check, and PDF reports in six languages.
