import { expect, it } from "vitest";
import {
  checkDetail,
  checkName,
  evidenceText,
  nativeText,
  readableDates,
} from "./native";
import { ENIGM_QR } from "../../core/enigm-qr";

it("names checks and keeps unknown ones as written", () => {
  expect(checkName("android_app_inventory", "es")).toBe("Apps instaladas");
  expect(checkName("mvt_dumpsys_accessibility", "de")).toBe(
    "MVT · Bedienungshilfen",
  );
  expect(checkName("mvt_unknown_module", "es")).toBe("MVT · unknown_module");
  expect(checkName("something_new", "es")).toBe("something_new");
});

it("carries the numbers over when it translates a detail", () => {
  const detail =
    "214 installed packages (61 user-installed) compared with signed app identifiers; 61 APK files hashed and compared with known malware and stalkerware hashes.";
  expect(checkDetail("android_app_inventory", detail, "es")).toMatch(
    /^214 apps instaladas \(61 no preinstaladas\).*61 archivos/,
  );
  expect(
    checkDetail(
      "local_indicators",
      "4182 files read; 2380441600 bytes examined; 3 x",
      "es",
    ),
  ).toContain("2,4 GB");
  expect(
    checkDetail(
      "android_network_settings",
      "Private DNS is off. A global HTTP proxy is set.",
      "fr",
    ),
  ).toBe("DNS privé désactivé. Un proxy réseau est configuré.");
  expect(checkDetail("local_indicators", "a future format", "es")).toBe(
    "a future format",
  );
});

it("translates app texts and evidence written by Enigm only", () => {
  expect(
    nativeText(
      "Preserve the report and consult a qualified incident responder before modifying the device.",
      "it",
    ),
  ).toMatch(/^Conserva questo rapporto/);
  expect(
    nativeText(
      "Published indicator: 2026-10-20T19:19:29Z. Historical infrastructure may have changed ownership. A match alone does not prove infection.",
      "es",
    ),
  ).toContain("20 de octubre de 2026");
  expect(evidenceText("installed app com.spy.app", "es")).toBe(
    "App instalada: com.spy.app",
  );
  expect(evidenceText("Unrecognised engine text: x", "es")).toBe(
    "Unrecognised engine text: x",
  );
});

it("ships a square QR code", () => {
  expect(ENIGM_QR).toHaveLength(25);
  expect(ENIGM_QR.every((row) => /^[01]{25}$/.test(row))).toBe(true);
});

it("translates the behaviour, integrity and diagnostics texts", () => {
  expect(
    evidenceText(
      "System integrity: the bootloader is unlocked: the system can be modified with physical access",
      "es",
    ),
  ).toBe(
    "Integridad del sistema: el gestor de arranque está desbloqueado: el sistema se puede modificar con acceso físico",
  );
  expect(
    nativeText(
      "If you did not modify this phone yourself, ask an expert to review it before using it for sensitive conversations: a modified system loses protections that stop spyware.",
      "es",
    ),
  ).toMatch(/^Si no modificaste tú este móvil/);
  expect(
    nativeText(
      "Only authorized, accessible artifacts were checked. No findings do not guarantee safety. A match is not a confirmed infection.",
      "de",
    ),
  ).toMatch(/^Nur autorisierte/);
  expect(
    checkDetail(
      "android_behavior",
      "61 apps not pre-installed were checked for spyware behaviour: hidden icons, names imitating system components, special access and sensitive permissions. 0 matched the spyware profile and 2 are listed for review. Read: x. This analysis cannot see apps hidden by a root exploit or a modified system.",
      "es",
    ),
  ).toMatch(/^61 apps no preinstaladas.*0 coinciden.*y 2 quedan/);
});

it("translates common MVT evidence", () => {
  expect(
    evidenceText(
      'Found accessibility service: "com.spy/.Watch" (enabled, bound)',
      "es",
    ),
  ).toBe("Servicio de accesibilidad activo: com.spy/.Watch");
  expect(
    evidenceText(
      '"package_verifier_enable = 0" (disabled APK package verification)',
      "pt",
    ),
  ).toBe(
    "Definição package_verifier_enable = 0 (verificação de pacotes APK desativada)",
  );
});

it("translates what the network analysis writes", () => {
  const es = "es" as const;
  // Check names.
  for (const id of [
    "network_names",
    "network_encrypted_dns",
    "network_periodic_connections",
    "android_background_upload",
  ])
    expect(checkName(id, es)).not.toBe(id);
  // Check details, as the app writes them.
  const details: Array<[string, string, string]> = [
    [
      "network_observation",
      "Observed for 342 seconds (at least 120, longer while the copy ran). Observation completed; a threat that stays quiet meanwhile may not show up.",
      "Red observada durante 342 s",
    ],
    [
      "network_pcap",
      "No traffic to or from the phone was captured, so there was nothing to compare with known spyware servers.",
      "no había nada que comparar",
    ],
    [
      "network_observation",
      "Observed for 3182 seconds without a single packet: the phone was probably not connected to Wi-Fi or mobile data.",
      "sin un solo paquete",
    ],
    [
      "network_observation",
      "Observed for 61 of at least 120 seconds: the phone ended the capture and it could not be resumed.",
      "el móvil cerró la captura y no se pudo reanudar",
    ],
    [
      "network_observation",
      "Observed for 0 of at least 120 seconds: the capture could not start.",
      "la captura no pudo empezar",
    ],
    [
      "network_names",
      "12 destination names read (0 DNS lookups, 11 TLS server names, 1 HTTP hosts) and compared with known spyware domains.",
      "12 destinos leídos",
    ],
    [
      "network_encrypted_dns",
      "No unencrypted DNS lookups were seen across 9 encrypted connections; iCloud Private Relay is on: destinations were read from the server names of encrypted connections and their addresses.",
      "iCloud Private Relay está activado",
    ],
    [
      "engine_isolation",
      "The engines that read the phone's data ran confined: only their own files, the system's and this scan's private folder, and no network beyond what each needs.",
      "se ejecutaron aislados",
    ],
    [
      "android_app_certificates",
      "No app was installed from outside the stores, so there was no signing certificate to read. Store and pre-installed apps are not read.",
      "Ninguna app se instaló fuera de las tiendas",
    ],
    [
      "network_periodic_connections",
      "2 destination(s) contacted repeatedly at a steady pace.",
      "2 destinos contactados",
    ],
    [
      "android_background_upload",
      "31 apps sent data in the background; 1 worth reviewing (installed outside the stores or acting like spyware).",
      "31 apps enviaron datos",
    ],
  ];
  for (const [id, detail, expected] of details)
    expect(checkDetail(id, detail, es)).toContain(expected);
  // Limitations and recommendations.
  for (const text of [
    "Captured for at least 120 seconds, and while the copy ran up to 2 hours, through the selected phone’s authorized USB service. This is a limited observation, not continuous monitoring or proof of no surveillance.",
    "Network coverage is partial: the observation did not reach 120 seconds or could not be verified. The captured traffic is analyzed without implying a complete observation.",
    "The phone sent and received nothing while its network was observed, so the network check could not show a threat. Connect the phone to Wi-Fi or mobile data and scan again to include it.",
    "IP endpoints, DNS questions and answers, TLS server names and HTTP hosts are decoded. QUIC (HTTP/3) and encrypted Client Hello hide server names, and encrypted DNS, tunnels, IP fragments and missing packets reduce coverage. No exfiltration inference is made.",
    "Review point: the phone contacted this address at a steady pace without ever looking up a name for it, which spyware does to leave no domain behind. Some services also connect by address.",
    "If you do not recognise this destination, find which app uses it and ask an expert to review the phone.",
    "Review point: spyware sends what it collects in the background, but backups and sync do too. The phone counts this since its usage statistics were last reset.",
    "If you do not recognise this app or why it sends so much, uninstall it and ask an expert to review the phone.",
  ])
    expect(nativeText(text, es)).not.toBe(text);
  // Evidence lines.
  expect(
    evidenceText(
      "4 connections to api.example.com (port 443) about every 60 seconds",
      es,
    ),
  ).toBe(
    "4 conexiones a api.example.com (puerto 443) cada 60 segundos aproximadamente",
  );
  expect(evidenceText("com.example.x sent 30 MB in the background", es)).toBe(
    "com.example.x envió 30 MB en segundo plano",
  );
});

it("translates the spyware intelligence texts", () => {
  const es = "es" as const;
  for (const id of ["ios_running_processes", "ios_lockdown_mode"])
    expect(checkName(id, es)).not.toBe(id);
  expect(
    checkDetail(
      "ios_running_processes",
      "212 process(es) were running when the sysdiagnose was created on 2026-11-26T09:12:00Z. Each was checked against signed process and path indicators and for executables running from unusual folders.",
      es,
    ),
  ).toMatch(
    /^212 procesos estaban en ejecución al crearse el sysdiagnose, el 26 de noviembre de 2026\./,
  );
  expect(
    checkDetail(
      "ios_lockdown_mode",
      "Lockdown Mode is off. People at risk of targeted spyware can turn it on in Settings, Privacy & Security.",
      es,
    ),
  ).toContain("Ajustes > Privacidad y seguridad");
  for (const text of [
    "Review point: spyware without servers of its own often reports to such hosts. Few ordinary apps use them, though some home and gaming services do.",
    "Find which app uses this host. If you do not recognise it, ask an expert to review the phone.",
    "Review point: the domain imitates a trusted brand, is a bare address or is on a free service that hides who runs it. Spyware and phishing are often delivered this way, but this alone does not show that the link was opened or that anything was installed.",
    "Review point: jailbreaking an iPhone is sometimes done by its owner. It also removes the protections that keep spyware out and lets it hide from scans like this one.",
  ])
    for (const language of ["es", "fr", "de", "it", "pt"] as const)
      expect(nativeText(text, language)).not.toBe(text);
  const evidence: Array<[string, string]> = [
    [
      "contacted by the phone: panel.duckdns.org: a dynamic DNS name, which follows a home or rented connection (DuckDNS)",
      "contactado por el móvil: panel.duckdns.org: un nombre de DNS dinámico, que sigue a una conexión doméstica o alquilada (DuckDNS)",
    ],
    [
      "contacted by the phone: panel.duckdns.org: a dynamic DNS name, which follows a home or rented connection (DuckDNS), 4 connections (port 443) about every 60 seconds",
      "contactado por el móvil: panel.duckdns.org: un nombre de DNS dinámico, que sigue a una conexión doméstica o alquilada (DuckDNS), 4 conexiones (puerto 443) cada 60 segundos aproximadamente",
    ],
    [
      "A global HTTP proxy is configured: relay.duckdns.org:8080 (a dynamic DNS name, which follows a home or rented connection, DuckDNS)",
      "Hay un proxy de red configurado: relay.duckdns.org:8080 (un nombre de DNS dinámico, que sigue a una conexión doméstica o alquilada, DuckDNS)",
    ],
    [
      "System integrity: the iPhone is jailbroken: programs ran from a jailbreak's folders (/var/jb/usr/sbin/sshd)",
      "Integridad del sistema: el iPhone tiene jailbreak: se ejecutaron programas desde las carpetas de un jailbreak (/var/jb/usr/sbin/sshd)",
    ],
    [
      "x.duckdns.org: link to a dynamic DNS name, which follows a home or rented connection (DuckDNS). Seen 2 time(s) in SMS or iMessage between 2026-11-20T10:00:00Z and 2026-11-21T09:00:00Z, e.g. https://x.duckdns.org/app",
      "x.duckdns.org: enlace a un nombre de DNS dinámico, que sigue a una conexión doméstica o alquilada (DuckDNS). Apariciones: 2, en SMS o iMessage, entre el 2026-11-20T10:00:00Z y el 2026-11-21T09:00:00Z. Ejemplo: https://x.duckdns.org/app",
    ],
    [
      "apple-id-verify.com: apple-id-verify.com combines the name apple with other words but is not owned by apple. Seen 1 time(s) in WhatsApp, e.g. https://apple-id-verify.com/",
      "apple-id-verify.com: apple-id-verify.com combina el nombre apple con otras palabras, pero no pertenece a apple. Apariciones: 1, en WhatsApp. Ejemplo: https://apple-id-verify.com/",
    ],
    [
      "/private/var/db/com.apple.xpc.roleaccountd.staging/bh: an executable ran from a system database folder, where iOS and App Store apps never run code; delayed 2 reboot(s) in shutdown.log (2026-11-20T10:00:00Z); was running when the sysdiagnose was created",
      "/private/var/db/com.apple.xpc.roleaccountd.staging/bh: se ejecutó un programa desde una carpeta de bases de datos del sistema, donde iOS y las apps de la App Store nunca ejecutan código; reinicios retrasados en shutdown.log: 2 (2026-11-20T10:00:00Z); estaba en ejecución al crearse el sysdiagnose",
    ],
    [
      "com.police.agent: installed from a computer over USB (ADB), not from an app store; accessibility service enabled (can read the screen and typing); used location while not on screen 10 min ago",
      "com.police.agent: instalada desde un ordenador por USB (ADB), no desde una tienda; servicio de accesibilidad activado (puede leer la pantalla y lo que escribes); usó la ubicación sin estar en pantalla hace 10 min",
    ],
    [
      "com.device.sync.service: installed from an APK file, not from an app store; runs in the background but has never been on screen in the phone's usage records",
      "com.device.sync.service: instalada desde un archivo APK, no desde una tienda; funciona en segundo plano pero nunca ha estado en pantalla según el registro de uso del teléfono",
    ],
    [
      "com.cloud.photos.backup: installed from a computer over USB (ADB), not from an app store; its records name com.android.vending as installer, but the install was started from a computer",
      "com.cloud.photos.backup: instalada desde un ordenador por USB (ADB), no desde una tienda; su registro indica com.android.vending como instalador, pero la instalación se inició desde un ordenador",
    ],
    [
      "com.sys.update.service: wakes the phone about 96 times a day but has never been on screen in the phone's usage records",
      "com.sys.update.service: despierta el móvil unas 96 veces al día pero nunca ha estado en pantalla según el registro de uso del teléfono",
    ],
    [
      "com.sys.update.service: wakes the phone about 30 times a day but has not been on screen for 20 days",
      "com.sys.update.service: despierta el móvil unas 30 veces al día pero lleva 20 días sin estar en pantalla",
    ],
    [
      "org.kde.kdeconnect_tp: runs in the background but has not been on screen for 69 days",
      "org.kde.kdeconnect_tp: funciona en segundo plano pero lleva 69 días sin estar en pantalla",
    ],
  ];
  for (const [english, spanish] of evidence)
    // Dates read as the report shows them, in this computer's time zone.
    expect(evidenceText(english, es)).toBe(readableDates(spanish, es));
  // Every other language of the app has them too, with no English phrase
  // left behind.
  const englishPhrases =
    /contacted by|dynamic DNS name|tunnel that|link to|Seen \d|executable ran|never run code|reboot\(s\)|sysdiagnose was created|installed from a computer|while not on screen| ago\b|about every|jailbroken|jailbreak's|global HTTP proxy|runs in the background|on screen|as installer|started from a computer|wakes the phone/;
  for (const language of ["fr", "de", "it", "pt"] as const) {
    for (const id of ["ios_running_processes", "ios_lockdown_mode"])
      expect(checkName(id, language)).not.toBe(id);
    for (const [english] of evidence)
      expect(evidenceText(english, language)).not.toMatch(englishPhrases);
  }
  // Engine messages that are not Enigm's stay as written.
  expect(evidenceText("Found a file on 2026-11-20, e.g. x", es)).toBe(
    "Found a file on 2026-11-20, e.g. x",
  );
});

it("translates Enigm's own DNS and VPN notes", () => {
  for (const language of ["es", "fr", "de", "it", "pt"] as const) {
    expect(checkName("network_vpn", language)).not.toBe("network_vpn");
    expect(
      checkDetail(
        "network_vpn",
        "The phone's traffic went through a VPN (WireGuard): its destinations travel encrypted inside it and could not be read. To check them, disconnect the VPN while the scan observes the network.",
        language,
      ),
    ).toContain("WireGuard");
    expect(
      checkDetail(
        "android_network_settings",
        "Private DNS uses Enigm DNS. No global HTTP proxy.",
        language,
      ),
    ).toContain("Enigm DNS");
  }
  expect(
    evidenceText(
      "Apple warning about state-sponsored attack received on 2026-11-20 10:00:00",
      "es",
    ),
  ).toBe(
    "Aviso de Apple de un ataque dirigido recibido el 2026-11-20 10:00:00",
  );
});

it("explains the age of an old indicator in every language", () => {
  const text =
    "Published 10 years ago: the domain or address may belong to someone else today. A match in old messages or history still points to that time.";
  for (const language of ["es", "fr", "de", "it", "pt"] as const) {
    expect(nativeText(text, language)).not.toBe(text);
    expect(nativeText(text, language)).toContain("10");
  }
});

it("translates the signing-certificate check and the rebuilt-app finding", () => {
  expect(checkName("android_app_certificates", "es")).toBe(
    "Certificados de las apps",
  );
  expect(
    checkDetail(
      "android_app_certificates",
      "Signing certificates of 3 apps from outside the stores read from their APK and compared with known spyware and stalkerware certificates and with the certificates developers publish. Store and pre-installed apps were not read.",
      "es",
    ),
  ).toMatch(/^Certificados de firma de 3 apps/);
  expect(
    evidenceText(
      "installed app org.thoughtcrime.securesms is not signed by Signal: signing certificate abc",
      "es",
    ),
  ).toBe(
    "la app instalada org.thoughtcrime.securesms no está firmada por Signal: certificado de firma abc",
  );
  expect(
    nativeText(
      "Signal publishes the certificates that sign its app (https://signal.org/android/apk/, checked 2026-11-28). A copy signed with another certificate was rebuilt by someone else; it may be a modified client the person installed knowingly, or spyware disguised as the app.",
      "es",
    ),
  ).toMatch(/^Signal publica los certificados .*signal\.org.*2026-11-28/);
  expect(
    nativeText(
      "Uninstall this copy and install Signal only from Google Play or its official website. If you did not install this copy yourself, have the phone reviewed by an expert first.",
      "fr",
    ),
  ).toMatch(/^Désinstallez cette copie et installez Signal/);
  expect(
    evidenceText(
      "signing certificate of com.example.notes: cb28 — mSpy (stalkerware)",
      "de",
    ),
  ).toMatch(/^Signaturzertifikat von com\.example\.notes/);
});

it("translates the security update check and its review point", () => {
  expect(checkName("ios_security_update", "es")).toBe(
    "Actualizaciones de seguridad",
  );
  expect(
    checkDetail(
      "ios_security_update",
      "iOS 26.0.1 is installed. Apple has published newer security updates: the latest for this iOS version is iOS 26.7.3 (2026-11-09). Since iOS 26.0.1 came out, CISA has listed 12 vulnerabilities of Apple's iPhone software that attackers exploit. Checked 2026-11-28.",
      "es",
    ),
  ).toMatch(
    /^Está instalado iOS 26\.0\.1\..*iOS 26\.7\.3.*12 vulnerabilidades/,
  );
  expect(
    checkDetail(
      "android_security_update",
      "Security patch 2026-01-05, 304 days older than Google's latest bulletin (2026-11-05). Checked 2026-11-28.",
      "de",
    ),
  ).toMatch(/^Sicherheitspatch 2026-01-05, 304 Tage/);
  expect(
    evidenceText(
      "iOS 26.0.1 is installed; Apple's latest security update for it is iOS 26.7.3 (2026-11-09), and 3 exploited vulnerabilities have been fixed since",
      "fr",
    ),
  ).toMatch(/^iOS 26\.0\.1 est installé.*3 vulnérabilités exploitées/);
  expect(
    nativeText(
      "Update to iOS 26.7.3 in Settings, General, Software Update.",
      "es",
    ),
  ).toBe(
    "Actualiza a iOS 26.7.3 en Ajustes > General > Actualización de software.",
  );
  expect(
    nativeText(
      "A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities. This is not a sign of spyware. Manufacturers publish Google's fixes with some delay.",
      "es",
    ),
  ).toMatch(/cierto retraso\.$/);
});

it("translates the system log check and its facts", () => {
  expect(checkName("ios_unified_log", "it")).toBe("Registro di sistema");
  expect(
    checkDetail(
      "ios_unified_log",
      "412 programs that wrote 90210 entries to the system log (37 files) checked against signed process and path indicators and for executables running from unusual folders. Only which programs ran and when was read, never the messages.",
      "es",
    ),
  ).toMatch(/^412 programas .* nunca los mensajes\.$/);
  expect(
    evidenceText(
      "/private/var/db/x/bh: an executable ran from a system database folder, where iOS and App Store apps never run code; wrote 12 entries to the system log from 2026-11-20T10:00:00Z to 2026-11-21T10:00:00Z",
      "es",
    ),
  ).toContain("escribió 12 entradas en el registro del sistema entre");
});

it("says in words when an indicator has no publication date, and translates monitoring apps", () => {
  expect(
    nativeText(
      "Published indicator of mSpy (stalkerware), without a publication date from its source. Historical infrastructure may have changed ownership. A match alone does not prove infection.",
      "es",
    ),
  ).toBe(
    "Indicador publicado de mSpy (stalkerware), sin fecha de publicación en su fuente. La infraestructura antigua puede haber cambiado de dueño: una coincidencia por sí sola no prueba una infección.",
  );
  expect(
    nativeText(
      "Published indicator of Life360 (watchware), without a publication date from its source. Monitoring apps (watchware) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent.",
      "de",
    ),
  ).toMatch(
    /^Veröffentlichter Indikator für Life360 \(watchware\).*Zustimmung zu verfolgen\.$/,
  );
  const dated = nativeText(
    "Published indicator: 2018-08-01, Pegasus. Historical infrastructure may have changed ownership. A match alone does not prove infection.",
    "es",
  );
  expect(dated).toMatch(/^Indicador publicado el .*Pegasus/);
  expect(dated).not.toMatch(/date unavailable|Invalid/);
});

it("agrees counted words with one or many in every language", () => {
  const upload = (n: number, m: number) =>
    `${n} apps sent data in the background; ${m} worth reviewing (installed outside the stores or acting like spyware).`;
  expect(checkDetail("android_background_upload", upload(1, 1), "es")).toBe(
    "1 app envió datos en segundo plano; 1 merece revisión (instalada fuera de las tiendas o con comportamiento de spyware).",
  );
  expect(
    checkDetail("android_background_upload", upload(31, 2), "es"),
  ).toContain(
    "31 apps enviaron datos en segundo plano; 2 merecen revisión (instaladas",
  );
  expect(
    checkDetail("android_background_upload", upload(1, 0), "en"),
  ).toContain("1 app sent data in the background; 0 are worth reviewing");
  expect(
    checkDetail("android_background_upload", upload(1, 1), "de"),
  ).toContain("1 App hat im Hintergrund Daten gesendet; 1 ist zu prüfen");
  expect(
    checkDetail(
      "network_periodic_connections",
      "1 destination(s) contacted repeatedly at a steady pace.",
      "fr",
    ),
  ).toBe("1 destination contactée à plusieurs reprises à un rythme régulier.");
  expect(
    checkDetail(
      "network_periodic_connections",
      "3 destination(s) contacted repeatedly at a steady pace.",
      "en",
    ),
  ).toBe("3 destinations contacted again and again at a steady pace.");
  // Counts inside evidence sentences, English included.
  const seen = (n: number) =>
    `apple-id-verify.com: apple-id-verify.com combines the name apple with other words but is not owned by apple. Seen ${n} time(s) in WhatsApp, e.g. https://apple-id-verify.com/`;
  expect(evidenceText(seen(1), "en")).toContain("Seen once in WhatsApp");
  expect(evidenceText(seen(4), "en")).toContain("Seen 4 times in WhatsApp");
  expect(
    evidenceText(
      "/private/var/tmp/x: an executable ran from a temporary folder; delayed 1 reboot(s) in shutdown.log (2026-11-20T10:00:00Z)",
      "en",
    ),
  ).toContain("delayed a reboot in shutdown.log");
  // A number that is not exactly one keeps the plural.
  expect(
    checkDetail("android_background_upload", upload(11, 21), "pt"),
  ).toContain("11 apps enviaram dados em segundo plano; 21 merecem revisão");
});

it("translates the attack sequence check and its note in every language", () => {
  const detail =
    "1 sequences of a sign in Messages followed within a week by code that iOS does not run. Signs without a time are not ordered; no sequence does not rule out spyware.";
  const note =
    "In sequence with ios.abc (2026-11-23T08:00:00Z): a sign in Messages followed by code that iOS does not run, the order of a zero-click attack. Severity and confidence were not increased.";
  expect(checkName("attack_sequence", "es")).toBe("Secuencia de ataque");
  expect(checkDetail("attack_sequence", detail, "es")).toMatch(
    /^1 secuencia de una señal en Mensajes/,
  );
  expect(checkDetail("attack_sequence", detail, "en")).toMatch(
    /^1 sequence of a sign/,
  );
  expect(nativeText(note, "es")).toMatch(
    /^En secuencia con ios\.abc \(.+\): una señal en Mensajes/,
  );
  for (const language of ["fr", "de", "it", "pt"] as const) {
    expect(checkName("attack_sequence", language)).not.toBe("attack_sequence");
    expect(checkDetail("attack_sequence", detail, language)).not.toMatch(
      /sequences of a sign/,
    );
    expect(nativeText(note, language)).not.toMatch(/In sequence with/);
  }
});

it("never shows an error code as a check's detail", () => {
  expect(
    checkDetail("mvt_artifact_analysis", "engine_isolation_failed", "es"),
  ).toMatch(/muévela a una tuya, como Descargas/);
  expect(
    checkDetail("mvt_artifact_analysis", "engine_integrity_failed", "en"),
  ).toBe(
    "One of the app's analysis tools is missing or has changed. Download the app again from scan.enigm.io.",
  );
  expect(checkDetail("network_pcap", "pcap_header_invalid", "fr")).toBe(
    "Il n’a pas pu être mené à bien.",
  );
  for (const language of ["es", "en", "fr", "de", "it", "pt"] as const)
    expect(
      checkDetail("mvt_artifact_analysis", "mvt_failed", language),
    ).not.toMatch(/_/);
  // Sentences are left to their own translations.
  expect(
    checkDetail(
      "network_pcap",
      "Network observation was not requested or is unavailable.",
      "es",
    ),
  ).toBe("No se pidió observar la red o no está disponible para este móvil.");
});
