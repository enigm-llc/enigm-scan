import type { Language } from "./i18n";
import {
  EXTRA_DETAILS,
  EXTRA_TEXTS,
  plural,
  translateFragments,
} from "./native-extra";
import { GAP_DETAILS, GAP_NAMES, GAP_SENTENCES, splitGap } from "./native-gaps";

/**
 * The analysis writes checks, recommendations and limitations in English, so
 * the report it returns stays the same across versions. These helpers show them in
 * the reader's language; numbers are carried over from the original text and
 * anything unrecognised is shown as written.
 */
type T = Record<Language, string>;
const LANGS: Language[] = ["es", "en", "fr", "de", "it", "pt"];
const t = (
  es: string,
  en: string,
  fr: string,
  de: string,
  it: string,
  pt: string,
): T => ({ es, en, fr, de, it, pt });

const NAMES: Record<string, T> = {
  ...GAP_NAMES,
  network_names: t(
    "Destinos de red",
    "Network destinations",
    "Destinations réseau",
    "Netzwerkziele",
    "Destinazioni di rete",
    "Destinos de rede",
  ),
  network_encrypted_dns: t(
    "DNS cifrado",
    "Encrypted DNS",
    "DNS chiffré",
    "Verschlüsseltes DNS",
    "DNS cifrato",
    "DNS encriptado",
  ),
  network_periodic_connections: t(
    "Conexiones periódicas",
    "Periodic connections",
    "Connexions périodiques",
    "Regelmäßige Verbindungen",
    "Connessioni periodiche",
    "Ligações periódicas",
  ),
  android_background_upload: t(
    "Datos enviados en segundo plano",
    "Data sent in the background",
    "Données envoyées en arrière-plan",
    "Im Hintergrund gesendete Daten",
    "Dati inviati in background",
    "Dados enviados em segundo plano",
  ),
  engine_isolation: t(
    "Aislamiento de los motores",
    "Engine isolation",
    "Isolement des moteurs",
    "Isolierung der Engines",
    "Isolamento dei motori",
    "Isolamento dos motores",
  ),
  evidence_snapshot: t(
    "Copia de las pruebas",
    "Evidence copy",
    "Copie des preuves",
    "Beweiskopie",
    "Copia delle prove",
    "Cópia das provas",
  ),
  local_indicators: t(
    "Comparación de archivos",
    "File comparison",
    "Comparaison des fichiers",
    "Dateiabgleich",
    "Confronto dei file",
    "Comparação de ficheiros",
  ),
  artifact_coverage: t(
    "Cobertura de archivos",
    "File coverage",
    "Couverture des fichiers",
    "Dateiabdeckung",
    "Copertura dei file",
    "Cobertura de ficheiros",
  ),
  android_app_inventory: t(
    "Apps instaladas",
    "Installed apps",
    "Applications installées",
    "Installierte Apps",
    "App installate",
    "Apps instaladas",
  ),
  ios_unified_log: t(
    "Registro del sistema",
    "System log",
    "Journal du système",
    "Systemprotokoll",
    "Registro di sistema",
    "Registo do sistema",
  ),
  ios_security_update: t(
    "Actualizaciones de seguridad",
    "Security updates",
    "Mises à jour de sécurité",
    "Sicherheitsupdates",
    "Aggiornamenti di sicurezza",
    "Atualizações de segurança",
  ),
  android_security_update: t(
    "Actualizaciones de seguridad",
    "Security updates",
    "Mises à jour de sécurité",
    "Sicherheitsupdates",
    "Aggiornamenti di sicurezza",
    "Atualizações de segurança",
  ),
  android_app_certificates: t(
    "Certificados de las apps",
    "App certificates",
    "Certificats des applications",
    "Zertifikate der Apps",
    "Certificati delle app",
    "Certificados das apps",
  ),
  android_network_snapshot: t(
    "Conexiones abiertas",
    "Open connections",
    "Connexions ouvertes",
    "Offene Verbindungen",
    "Connessioni aperte",
    "Ligações abertas",
  ),
  android_network_settings: t(
    "DNS y proxy",
    "DNS and proxy",
    "DNS et proxy",
    "DNS und Proxy",
    "DNS e proxy",
    "DNS e proxy",
  ),
  android_security_patch: t(
    "Parche de seguridad",
    "Security patch",
    "Correctif de sécurité",
    "Sicherheitspatch",
    "Patch di sicurezza",
    "Patch de segurança",
  ),
  mvt_artifact_analysis: t(
    "Análisis forense (MVT)",
    "Forensic analysis (MVT)",
    "Analyse forensique (MVT)",
    "Forensische Analyse (MVT)",
    "Analisi forense (MVT)",
    "Análise forense (MVT)",
  ),
  mvt_alert_import: t(
    "Alertas forenses (MVT)",
    "Forensic alerts (MVT)",
    "Alertes forensiques (MVT)",
    "Forensische Warnungen (MVT)",
    "Avvisi forensi (MVT)",
    "Alertas forenses (MVT)",
  ),
  mvt_routine_alerts: t(
    "Avisos habituales descartados",
    "Routine alerts set aside",
    "Alertes courantes écartées",
    "Übliche Warnungen ausgeblendet",
    "Avvisi abituali esclusi",
    "Alertas habituais descartados",
  ),
  mvt_alert_limit: t(
    "Límite de alertas",
    "Alert limit",
    "Limite d’alertes",
    "Warnungslimit",
    "Limite di avvisi",
    "Limite de alertas",
  ),
  attack_sequence: t(
    "Secuencia de ataque",
    "Attack sequence",
    "Séquence d’attaque",
    "Angriffsablauf",
    "Sequenza d’attacco",
    "Sequência de ataque",
  ),
  evidence_correlation: t(
    "Correlación de eventos",
    "Event correlation",
    "Corrélation des événements",
    "Ereigniskorrelation",
    "Correlazione degli eventi",
    "Correlação de eventos",
  ),
  network_observation: t(
    "Observación de red",
    "Network observation",
    "Observation du réseau",
    "Netzwerkbeobachtung",
    "Osservazione della rete",
    "Observação da rede",
  ),
  network_pcap: t(
    "Tráfico de red",
    "Network traffic",
    "Trafic réseau",
    "Netzwerkverkehr",
    "Traffico di rete",
    "Tráfego de rede",
  ),
  network_findings_limit: t(
    "Límite de indicios de red",
    "Network finding limit",
    "Limite des signaux réseau",
    "Limit für Netzwerkhinweise",
    "Limite di indizi di rete",
    "Limite de indícios de rede",
  ),
  media_selection: t(
    "Fotos y vídeos omitidos",
    "Photos and videos skipped",
    "Photos et vidéos ignorées",
    "Fotos und Videos ausgelassen",
    "Foto e video esclusi",
    "Fotos e vídeos omitidos",
  ),
  backup_decryption: t(
    "Copia de seguridad cifrada",
    "Encrypted backup",
    "Sauvegarde chiffrée",
    "Verschlüsseltes Backup",
    "Backup cifrato",
    "Cópia de segurança encriptada",
  ),
  android_behavior: t(
    "Comportamiento de las apps",
    "App behaviour",
    "Comportement des applications",
    "Verhalten der Apps",
    "Comportamento delle app",
    "Comportamento das apps",
  ),
  android_system_integrity: t(
    "Integridad del sistema",
    "System integrity",
    "Intégrité du système",
    "Systemintegrität",
    "Integrità del sistema",
    "Integridade do sistema",
  ),
  enigm_link_and_profile_analysis: t(
    "Enlaces y perfiles",
    "Links and profiles",
    "Liens et profils",
    "Links und Profile",
    "Link e profili",
    "Ligações e perfis",
  ),
  ios_crash_reports: t(
    "Informes de fallos del iPhone",
    "iPhone crash reports",
    "Rapports de plantage de l’iPhone",
    "iPhone-Absturzberichte",
    "Rapporti di arresto dell’iPhone",
    "Relatórios de falhas do iPhone",
  ),
  ios_shutdown_log: t(
    "Registro de apagado del iPhone",
    "iPhone shutdown log",
    "Journal d’arrêt de l’iPhone",
    "iPhone-Ausschaltprotokoll",
    "Log di spegnimento dell’iPhone",
    "Registo de encerramento do iPhone",
  ),
  ios_running_processes: t(
    "Procesos en ejecución del iPhone",
    "iPhone running processes",
    "Processus en cours sur l’iPhone",
    "Laufende Prozesse des iPhone",
    "Processi in esecuzione sull’iPhone",
    "Processos em execução no iPhone",
  ),
  ios_backup_traces: t(
    "Rastros en la copia del iPhone",
    "Traces in the iPhone backup",
    "Traces dans la sauvegarde de l’iPhone",
    "Spuren im iPhone-Backup",
    "Tracce nel backup dell’iPhone",
    "Vestígios na cópia do iPhone",
  ),
  android_hidden_apps: t(
    "Apps escondidas",
    "Hidden apps",
    "Applications cachées",
    "Versteckte Apps",
    "App nascoste",
    "Apps escondidas",
  ),
  android_system_tampering: t(
    "Manipulación del sistema",
    "System tampering",
    "Manipulation du système",
    "Manipulation des Systems",
    "Manomissione del sistema",
    "Manipulação do sistema",
  ),
  ios_code_integrity: t(
    "Código en ejecución del iPhone",
    "Code running on the iPhone",
    "Code en cours d’exécution sur l’iPhone",
    "Auf dem iPhone ausgeführter Code",
    "Codice in esecuzione sull’iPhone",
    "Código em execução no iPhone",
  ),
  ios_system_volume: t(
    "Volumen del sistema del iPhone",
    "iPhone system volume",
    "Volume système de l’iPhone",
    "Systemvolume des iPhone",
    "Volume di sistema dell’iPhone",
    "Volume do sistema do iPhone",
  ),
  android_running_processes: t(
    "Procesos en ejecución del móvil",
    "Running processes of the phone",
    "Processus en cours sur le téléphone",
    "Laufende Prozesse des Geräts",
    "Processi in esecuzione sul telefono",
    "Processos em execução no telemóvel",
  ),
  ios_lockdown_mode: t(
    "Modo de aislamiento",
    "Lockdown Mode",
    "Mode Isolement",
    "Blockierungsmodus",
    "Modalità di isolamento",
    "Modo de Isolamento",
  ),
  ios_diagnostics_finding_limit: t(
    "Límite de indicios de diagnóstico",
    "Diagnostics finding limit",
    "Limite des signaux de diagnostic",
    "Limit für Diagnosehinweise",
    "Limite di indizi diagnostici",
    "Limite de indícios de diagnóstico",
  ),
  network_vpn: t(
    "VPN durante la observación",
    "VPN during the observation",
    "VPN pendant l’observation",
    "VPN während der Beobachtung",
    "VPN durante l’osservazione",
    "VPN durante a observação",
  ),
  network_lookalike_domains: t(
    "Dominios que imitan a otros",
    "Look-alike domains",
    "Domaines imitant d’autres",
    "Nachgeahmte Domains",
    "Domini che ne imitano altri",
    "Domínios que imitam outros",
  ),
  finding_limit: t(
    "Límite de indicios",
    "Finding limit",
    "Limite de signaux",
    "Hinweislimit",
    "Limite di indizi",
    "Limite de indícios",
  ),
};

/** MVT modules people can recognise; the rest keep the module name. */
const MODULES: Array<[RegExp, T]> = [
  [
    /accessibility/,
    t(
      "Servicios de accesibilidad",
      "Accessibility services",
      "Services d’accessibilité",
      "Bedienungshilfen",
      "Servizi di accessibilità",
      "Serviços de acessibilidade",
    ),
  ],
  [
    /appops/,
    t(
      "Permisos de las apps",
      "App permissions",
      "Autorisations des applications",
      "App-Berechtigungen",
      "Autorizzazioni delle app",
      "Permissões das apps",
    ),
  ],
  [
    /batterydaily/,
    t(
      "Actualizaciones de apps por día",
      "App updates by day",
      "Mises à jour des applications par jour",
      "App-Updates pro Tag",
      "Aggiornamenti delle app per giorno",
      "Atualizações de apps por dia",
    ),
  ],
  [
    /batteryhistory/,
    t(
      "Historial de actividad de las apps",
      "App activity history",
      "Historique d’activité des applications",
      "Verlauf der App-Aktivität",
      "Cronologia delle attività delle app",
      "Histórico de atividade das apps",
    ),
  ],
  [
    /dbinfo/,
    t(
      "Bases de datos de las apps",
      "App databases",
      "Bases de données des applications",
      "App-Datenbanken",
      "Database delle app",
      "Bases de dados das apps",
    ),
  ],
  [
    /platformcompat/,
    t(
      "Compatibilidad de las apps",
      "App compatibility",
      "Compatibilité des applications",
      "App-Kompatibilität",
      "Compatibilità delle app",
      "Compatibilidade das apps",
    ),
  ],
  [
    /adb/,
    t(
      "Depuración USB (ADB)",
      "USB debugging (ADB)",
      "Débogage USB (ADB)",
      "USB-Debugging (ADB)",
      "Debug USB (ADB)",
      "Depuração USB (ADB)",
    ),
  ],
  [
    /timestamp/,
    t(
      "Fechas del informe de errores",
      "Bug report dates",
      "Dates du rapport de bogue",
      "Daten des Fehlerberichts",
      "Date della segnalazione di bug",
      "Datas do relatório de erros",
    ),
  ],
  [
    /rootbinar/,
    t(
      "Binarios de root",
      "Root binaries",
      "Binaires root",
      "Root-Binärdateien",
      "Binari di root",
      "Binários de root",
    ),
  ],
  [
    /battery/,
    t(
      "Historial de apps",
      "App history",
      "Historique des applications",
      "App-Verlauf",
      "Cronologia delle app",
      "Histórico das apps",
    ),
  ],
  [
    /package/,
    t(
      "Paquetes instalados",
      "Installed packages",
      "Paquets installés",
      "Installierte Pakete",
      "Pacchetti installati",
      "Pacotes instalados",
    ),
  ],
  [
    /setting/,
    t(
      "Ajustes del sistema",
      "System settings",
      "Réglages du système",
      "Systemeinstellungen",
      "Impostazioni di sistema",
      "Definições do sistema",
    ),
  ],
  [
    /getprop|propert/,
    t(
      "Propiedades del sistema",
      "System properties",
      "Propriétés du système",
      "Systemeigenschaften",
      "Proprietà di sistema",
      "Propriedades do sistema",
    ),
  ],
  [
    /tombstone/,
    t(
      "Cierres inesperados",
      "Unexpected crashes",
      "Plantages inattendus",
      "Unerwartete Abstürze",
      "Arresti imprevisti",
      "Falhas inesperadas",
    ),
  ],
  [
    /process/,
    t(
      "Procesos en ejecución",
      "Running processes",
      "Processus en cours",
      "Laufende Prozesse",
      "Processi in esecuzione",
      "Processos em execução",
    ),
  ],
  [
    /mount/,
    t(
      "Particiones del sistema",
      "System partitions",
      "Partitions du système",
      "Systempartitionen",
      "Partizioni di sistema",
      "Partições do sistema",
    ),
  ],
  [
    /receiver/,
    t(
      "Receptores de eventos",
      "Event receivers",
      "Récepteurs d’événements",
      "Ereignisempfänger",
      "Ricevitori di eventi",
      "Recetores de eventos",
    ),
  ],
  [
    /activit/,
    t(
      "Actividades de las apps",
      "App activities",
      "Activités des applications",
      "App-Aktivitäten",
      "Attività delle app",
      "Atividades das apps",
    ),
  ],
  [
    /sms|messag/,
    t(
      "Mensajes",
      "Messages",
      "Messages",
      "Nachrichten",
      "Messaggi",
      "Mensagens",
    ),
  ],
  [
    /safari|chrome|browser|webkit|history/,
    t(
      "Historial del navegador",
      "Browser history",
      "Historique du navigateur",
      "Browserverlauf",
      "Cronologia del browser",
      "Histórico do navegador",
    ),
  ],
  [
    /profile/,
    t(
      "Perfiles de configuración",
      "Configuration profiles",
      "Profils de configuration",
      "Konfigurationsprofile",
      "Profili di configurazione",
      "Perfis de configuração",
    ),
  ],
  [
    /shutdown|log/,
    t(
      "Registros del sistema",
      "System logs",
      "Journaux du système",
      "Systemprotokolle",
      "Log di sistema",
      "Registos do sistema",
    ),
  ],
];
/** MVT's iPhone modules by name, each with its own label. */
const IOS_MODULES: Record<string, T> = {
  calls: t("Llamadas", "Calls", "Appels", "Anrufe", "Chiamate", "Chamadas"),
  chromefavicon: t(
    "Iconos de webs de Chrome",
    "Chrome website icons",
    "Icônes de sites de Chrome",
    "Website-Symbole von Chrome",
    "Icone dei siti di Chrome",
    "Ícones de sites do Chrome",
  ),
  firefoxfavicon: t(
    "Iconos de webs de Firefox",
    "Firefox website icons",
    "Icônes de sites de Firefox",
    "Website-Symbole von Firefox",
    "Icone dei siti di Firefox",
    "Ícones de sites do Firefox",
  ),
  backupinfo: t(
    "Datos de la copia",
    "Backup details",
    "Données de la sauvegarde",
    "Backup-Angaben",
    "Dati del backup",
    "Dados da cópia",
  ),
  manifest: t(
    "Índice de la copia",
    "Backup index",
    "Index de la sauvegarde",
    "Backup-Index",
    "Indice del backup",
    "Índice da cópia",
  ),
  configurationprofiles: t(
    "Perfiles de configuración",
    "Configuration profiles",
    "Profils de configuration",
    "Konfigurationsprofile",
    "Profili di configurazione",
    "Perfis de configuração",
  ),
  profileevents: t(
    "Historial de perfiles",
    "Profile history",
    "Historique des profils",
    "Profilverlauf",
    "Cronologia dei profili",
    "Histórico de perfis",
  ),
  applications: t(
    "Apps instaladas",
    "Installed apps",
    "Apps installées",
    "Installierte Apps",
    "App installate",
    "Apps instaladas",
  ),
  globalpreferences: t(
    "Preferencias del sistema",
    "System preferences",
    "Préférences du système",
    "Systemeinstellungen",
    "Preferenze di sistema",
    "Preferências do sistema",
  ),
  sms: t(
    "Mensajes",
    "Messages",
    "Messages",
    "Nachrichten",
    "Messaggi",
    "Mensagens",
  ),
  smsattachments: t(
    "Adjuntos de mensajes",
    "Message attachments",
    "Pièces jointes des messages",
    "Nachrichtenanhänge",
    "Allegati dei messaggi",
    "Anexos de mensagens",
  ),
  whatsapp: t(
    "WhatsApp",
    "WhatsApp",
    "WhatsApp",
    "WhatsApp",
    "WhatsApp",
    "WhatsApp",
  ),
  safarihistory: t(
    "Historial de Safari",
    "Safari history",
    "Historique de Safari",
    "Safari-Verlauf",
    "Cronologia di Safari",
    "Histórico do Safari",
  ),
  safaribrowserstate: t(
    "Pestañas de Safari",
    "Safari tabs",
    "Onglets de Safari",
    "Safari-Tabs",
    "Schede di Safari",
    "Separadores do Safari",
  ),
  webkitresourceloadstatistics: t(
    "Sitios web visitados (WebKit)",
    "Websites visited (WebKit)",
    "Sites visités (WebKit)",
    "Besuchte Websites (WebKit)",
    "Siti visitati (WebKit)",
    "Sites visitados (WebKit)",
  ),
  webkitsessionresourcelog: t(
    "Recursos web cargados (WebKit)",
    "Web resources loaded (WebKit)",
    "Ressources web chargées (WebKit)",
    "Geladene Webressourcen (WebKit)",
    "Risorse web caricate (WebKit)",
    "Recursos web carregados (WebKit)",
  ),
  calendar: t(
    "Calendario",
    "Calendar",
    "Calendrier",
    "Kalender",
    "Calendario",
    "Calendário",
  ),
  contacts: t(
    "Contactos",
    "Contacts",
    "Contacts",
    "Kontakte",
    "Contatti",
    "Contactos",
  ),
  shortcuts: t(
    "Atajos",
    "Shortcuts",
    "Raccourcis",
    "Kurzbefehle",
    "Comandi rapidi",
    "Atalhos",
  ),
  tcc: t(
    "Permisos de privacidad",
    "Privacy permissions",
    "Autorisations de confidentialité",
    "Datenschutzberechtigungen",
    "Permessi privacy",
    "Permissões de privacidade",
  ),
  idstatuscache: t(
    "Contactos de iMessage y FaceTime",
    "iMessage and FaceTime contacts",
    "Contacts iMessage et FaceTime",
    "iMessage- und FaceTime-Kontakte",
    "Contatti iMessage e FaceTime",
    "Contactos do iMessage e FaceTime",
  ),
  interactionc: t(
    "Interacciones con contactos",
    "Contact interactions",
    "Interactions avec les contacts",
    "Kontaktinteraktionen",
    "Interazioni con i contatti",
    "Interações com contactos",
  ),
  locationdclients: t(
    "Apps con acceso a la ubicación",
    "Apps with location access",
    "Apps avec accès à la position",
    "Apps mit Standortzugriff",
    "App con accesso alla posizione",
    "Apps com acesso à localização",
  ),
  osanalyticsaddaily: t(
    "Uso de red por proceso",
    "Network use by process",
    "Usage réseau par processus",
    "Netzwerknutzung pro Prozess",
    "Uso di rete per processo",
    "Uso de rede por processo",
  ),
  datausage: t(
    "Uso de datos por proceso",
    "Data use by process",
    "Données utilisées par processus",
    "Datennutzung pro Prozess",
    "Uso dei dati per processo",
    "Uso de dados por processo",
  ),
  chromehistory: t(
    "Historial de Chrome",
    "Chrome history",
    "Historique de Chrome",
    "Chrome-Verlauf",
    "Cronologia di Chrome",
    "Histórico do Chrome",
  ),
  firefoxhistory: t(
    "Historial de Firefox",
    "Firefox history",
    "Historique de Firefox",
    "Firefox-Verlauf",
    "Cronologia di Firefox",
    "Histórico do Firefox",
  ),
};

export function moduleLabel(module: string, language: Language) {
  const key = module.toLowerCase().replace(/[^a-z]/g, "");
  if (IOS_MODULES[key]) return IOS_MODULES[key][language];
  const found = MODULES.find(([pattern]) => pattern.test(key));
  return found ? found[1][language] : null;
}

/** Why MVT found nothing to read for a module: what an iPhone copy holds. */
function skippedBecause(id: string, language: Language) {
  const module = id.slice(4).toLowerCase();
  if (["calls", "idstatuscache", "interactionc"].includes(module))
    return (
      " " +
      t(
        "Apple solo incluye estos datos en las copias cifradas (con contraseña de copia).",
        "Apple includes this data only in encrypted copies (with a backup password).",
        "Apple n’inclut ces données que dans les copies chiffrées (avec un mot de passe de sauvegarde).",
        "Apple nimmt diese Daten nur in verschlüsselte Kopien auf (mit Backup-Passwort).",
        "Apple include questi dati solo nelle copie cifrate (con password di backup).",
        "A Apple só inclui estes dados nas cópias encriptadas (com palavra-passe de cópia).",
      )[language]
    );
  if (module.startsWith("chrome") || module.startsWith("firefox"))
    return (
      " " +
      t(
        "Este navegador no está instalado o no dejó datos en la copia.",
        "This browser is not installed or left no data in the copy.",
        "Ce navigateur n’est pas installé ou n’a laissé aucune donnée dans la copie.",
        "Dieser Browser ist nicht installiert oder hat keine Daten in der Kopie hinterlassen.",
        "Questo browser non è installato o non ha lasciato dati nella copia.",
        "Este navegador não está instalado ou não deixou dados na cópia.",
      )[language]
    );
  if (module === "whatsapp")
    return (
      " " +
      t(
        "WhatsApp no está instalado o no dejó su base de datos de chats en la copia.",
        "WhatsApp is not installed or left no chat database in the copy.",
        "WhatsApp n’est pas installé ou n’a laissé aucune base de discussions dans la copie.",
        "WhatsApp ist nicht installiert oder hat keine Chat-Datenbank in der Kopie hinterlassen.",
        "WhatsApp non è installato o non ha lasciato il database delle chat nella copia.",
        "O WhatsApp não está instalado ou não deixou a base de dados das conversas na cópia.",
      )[language]
    );
  return "";
}
export function checkName(id: string, language: Language) {
  if (NAMES[id]) return NAMES[id][language];
  const module = /^mvt_(.+)$/.exec(id)?.[1];
  if (module) return `MVT · ${moduleLabel(module, language) ?? module}`;
  return id;
}

const fmt = (template: string, values: Array<string | number>) =>
  plural(template, values).replace(/\{(\d)\}/g, (_, i) =>
    String(values[Number(i)] ?? ""),
  );
const num = (value: string, language: Language) =>
  Number(value).toLocaleString(language);
function bytes(value: string, language: Language) {
  const n = Number(value);
  const [size, unit] =
    n >= 1e9
      ? [n / 1e9, "gigabyte"]
      : n >= 1e6
        ? [n / 1e6, "megabyte"]
        : [n / 1e3, "kilobyte"];
  return new Intl.NumberFormat(language, {
    style: "unit",
    unit,
    maximumFractionDigits: 1,
  }).format(size);
}
function day(value: string, language: Language): string {
  // The family the source names follows the date: `2024-12-13, NoviSpy`.
  const family = /^(\d{4}-\d{2}-\d{2}), (.+)$/.exec(value);
  if (family) return `${day(family[1], language)} (${family[2]})`;
  const date = new Date(
    /^\d{4}-\d{2}-\d{2}$/.test(value) ? `${value}T12:00:00Z` : value,
  );
  return Number.isNaN(date.getTime())
    ? value
    : // A calendar date, the same everywhere: never shifted by the time zone.
      date.toLocaleDateString(language, { dateStyle: "long", timeZone: "UTC" });
}

const STATE: Record<string, T> = {
  completed: t(
    "completada",
    "completed",
    "terminée",
    "abgeschlossen",
    "completata",
    "concluída",
  ),
  skipped: t(
    "omitida",
    "skipped",
    "ignorée",
    "übersprungen",
    "saltata",
    "omitida",
  ),
  empty: t(
    "completada, sin datos de este tipo en el móvil",
    "completed, no data of this kind on the phone",
    "terminée, aucune donnée de ce type sur le téléphone",
    "abgeschlossen, keine Daten dieser Art auf dem Smartphone",
    "completata, nessun dato di questo tipo sul telefono",
    "concluída, sem dados deste tipo no telemóvel",
  ),
  none: t(
    "no aplica a estos datos",
    "not applicable to this data",
    "sans objet pour ces données",
    "für diese Daten nicht anwendbar",
    "non applicabile a questi dati",
    "não se aplica a estes dados",
  ),
  failed: t(
    "fallida",
    "failed",
    "échouée",
    "fehlgeschlagen",
    "non riuscita",
    "falhada",
  ),
};

/** [pattern, template per language, how each captured group is shown]. */
type Rule = [RegExp, T, Array<"n" | "b" | "d" | "s" | "raw">?];
const DETAILS: Record<string, Rule[]> = {
  engine_isolation: [
    [
      /^MVT, which reads the phone's data, ran isolated/,
      t(
        "MVT, que lee los datos del móvil, se ejecutó aislado: solo podía acceder a sus propios archivos, a los del sistema y a la carpeta privada de este análisis, y a ninguna red. Los programas que copian el móvil por USB se ejecutaron con los permisos de tu cuenta: un programa aislado no puede llegar al controlador USB ni al servicio de dispositivos de Apple.",
        "MVT, which reads the phone’s data, ran isolated: it could reach only its own files, the system’s and this scan’s private folder, and no network. The programs that copy the phone over USB ran with your account’s permissions: an isolated program cannot reach the USB driver or Apple’s device service.",
        "MVT, qui lit les données du téléphone, a été exécuté isolé : il n’avait accès qu’à ses propres fichiers, à ceux du système et au dossier privé de cette analyse, et à aucun réseau. Les programmes qui copient le téléphone par USB ont été exécutés avec les autorisations de votre compte : un programme isolé ne peut atteindre ni le pilote USB ni le service d’appareils d’Apple.",
        "MVT, das die Daten des Smartphones liest, lief isoliert: Es erreichte nur seine eigenen Dateien, die des Systems und den privaten Ordner dieser Analyse und kein Netzwerk. Die Programme, die das Smartphone per USB kopieren, liefen mit den Rechten Ihres Kontos: Ein isoliertes Programm erreicht weder den USB-Treiber noch Apples Gerätedienst.",
        "MVT, che legge i dati del telefono, è stato eseguito isolato: poteva accedere solo ai propri file, a quelli del sistema e alla cartella privata di questa analisi, e a nessuna rete. I programmi che copiano il telefono via USB sono stati eseguiti con i permessi del tuo account: un programma isolato non può raggiungere il driver USB né il servizio dispositivi di Apple.",
        "O MVT, que lê os dados do telemóvel, foi executado isolado: só podia aceder aos seus próprios ficheiros, aos do sistema e à pasta privada desta análise, e a nenhuma rede. Os programas que copiam o telemóvel por USB foram executados com as permissões da sua conta: um programa isolado não consegue chegar ao controlador USB nem ao serviço de dispositivos da Apple.",
      ),
    ],
    [
      /^The engines that read the phone's data ran confined: only/,
      t(
        "Los programas que leen los datos del móvil se ejecutaron aislados: solo podían acceder a sus propios archivos, a los del sistema y a la carpeta privada de este análisis, y a ninguna red más allá de la que cada uno necesita.",
        "The programs that read the phone’s data ran isolated: they could reach only their own files, the system’s and this scan’s private folder, and no network beyond what each one needs.",
        "Les programmes qui lisent les données du téléphone ont été exécutés isolés : ils n’avaient accès qu’à leurs propres fichiers, à ceux du système et au dossier privé de cette analyse, et à aucun réseau au-delà de ce dont chacun a besoin.",
        "Die Programme, die die Daten des Smartphones lesen, liefen isoliert: Sie erreichten nur ihre eigenen Dateien, die des Systems und den privaten Ordner dieser Analyse und kein Netzwerk außer dem, das jedes braucht.",
        "I programmi che leggono i dati del telefono sono stati eseguiti isolati: potevano accedere solo ai propri file, a quelli del sistema e alla cartella privata di questa analisi, e a nessuna rete oltre a quella che serve a ciascuno.",
        "Os programas que leem os dados do telemóvel foram executados isolados: só podiam aceder aos seus próprios ficheiros, aos do sistema e à pasta privada desta análise, e a nenhuma rede além da que cada um precisa.",
      ),
    ],
    [
      /^The engines that read the phone's data ran confined to their own files/,
      t(
        "Los programas que leen los datos del móvil se ejecutaron aislados en sus propios archivos, los del sistema y la carpeta privada de este análisis; este sistema no permite limitar su acceso a la red.",
        "The programs that read the phone’s data ran isolated to their own files, the system’s and this scan’s private folder; this system cannot limit their network access.",
        "Les programmes qui lisent les données du téléphone ont été isolés dans leurs propres fichiers, ceux du système et le dossier privé de cette analyse ; ce système ne permet pas de limiter leur accès au réseau.",
        "Die Programme, die die Daten des Smartphones lesen, liefen isoliert auf ihre eigenen Dateien, die des Systems und den privaten Ordner dieser Analyse; dieses System kann ihren Netzwerkzugriff nicht begrenzen.",
        "I programmi che leggono i dati del telefono sono stati isolati nei propri file, in quelli del sistema e nella cartella privata di questa analisi; questo sistema non permette di limitarne l’accesso alla rete.",
        "Os programas que leem os dados do telemóvel foram isolados nos seus próprios ficheiros, nos do sistema e na pasta privada desta análise; este sistema não permite limitar o seu acesso à rede.",
      ),
    ],
    [
      /^This system offers no way to confine the engines/,
      t(
        "Este sistema no permite aislar los programas que leen los datos del móvil: se ejecutaron con los permisos de tu cuenta, limitados solo en tiempo, tamaño de archivo y entorno.",
        "This system offers no way to isolate the programs that read the phone’s data: they ran with your account’s permissions, limited only in time, file size and environment.",
        "Ce système ne permet pas d’isoler les programmes qui lisent les données du téléphone : ils ont été exécutés avec les autorisations de votre compte, limités seulement en durée, en taille de fichier et en environnement.",
        "Dieses System bietet keine Möglichkeit, die Programme zu isolieren, die die Daten des Smartphones lesen: Sie liefen mit den Rechten Ihres Kontos, begrenzt nur in Zeit, Dateigröße und Umgebung.",
        "Questo sistema non permette di isolare i programmi che leggono i dati del telefono: sono stati eseguiti con i permessi del tuo account, limitati solo nel tempo, nella dimensione dei file e nell’ambiente.",
        "Este sistema não permite isolar os programas que leem os dados do telemóvel: foram executados com as permissões da sua conta, limitados apenas em tempo, tamanho de ficheiro e ambiente.",
      ),
    ],
  ],
  evidence_snapshot: [
    [
      /^(\d+) acquired files checked in place.*?; (\d+) links or special entries removed/s, // NOSONAR: short text written by the app
      t(
        "Archivos obtenidos del móvil: {0}, revisados en un espacio temporal privado. Enlaces o entradas especiales eliminados antes del análisis: {1}.",
        "Files acquired from the phone: {0}, checked in a private temporary workspace. Links or special entries removed before analysis: {1}.",
        "Fichiers obtenus du téléphone : {0}, vérifiés dans un espace temporaire privé. Liens ou entrées spéciales supprimés avant l’analyse : {1}.",
        "Vom Smartphone übernommene Dateien: {0}, geprüft in einem privaten temporären Bereich. Vor der Analyse entfernte Links oder Sondereinträge: {1}.",
        "File acquisiti dal telefono: {0}, controllati in uno spazio temporaneo privato. Collegamenti o voci speciali rimossi prima dell’analisi: {1}.",
        "Ficheiros obtidos do telemóvel: {0}, verificados num espaço temporário privado. Ligações ou entradas especiais removidas antes da análise: {1}.",
      ),
      ["n", "n"],
    ],
    [
      /^(\d+) authorized files copied to a private parser workspace; (\d+) entries omitted/s,
      t(
        "{0} {0?archivo copiado|archivos copiados} a un espacio privado de análisis; {1} {1?entrada omitida|entradas omitidas}. Los originales no se pasaron a los analizadores.",
        "{0} {0?file|files} copied to a private analysis workspace; {1} {1?entry|entries} omitted. Originals were not passed to the parsers.",
        "{0} {0?fichier copié|fichiers copiés} dans un espace d’analyse privé ; {1} {1?entrée ignorée|entrées ignorées}. Les originaux n’ont pas été transmis aux analyseurs.",
        "{0} {0?Datei|Dateien} in einen privaten Analysebereich kopiert; {1} {1?Eintrag|Einträge} ausgelassen. Die Originale wurden nicht an die Parser übergeben.",
        "{0} {0?file copiato|file copiati} in uno spazio di analisi privato; {1} {1?voce omessa|voci omesse}. Gli originali non sono stati passati agli analizzatori.",
        "{0} {0?ficheiro copiado|ficheiros copiados} para um espaço de análise privado; {1} {1?entrada omitida|entradas omitidas}. Os originais não foram passados aos analisadores.",
      ),
      ["n", "n"],
    ],
  ],
  local_indicators: [
    [
      /^(\d+) files read; (\d+) bytes examined; (\d+) /,
      t(
        "{0} {0?archivo leído|archivos leídos} ({1}) y {0?comparado|comparados} con los indicadores firmados; {2} {2?entrada inaccesible, especial o fuera de límite omitida|entradas inaccesibles, especiales o fuera de límite omitidas}.",
        "{0} {0?file|files} read ({1}) and compared with the signed indicators; {2} inaccessible, special or over-limit {2?entry|entries} omitted.",
        "{0} {0?fichier lu|fichiers lus} ({1}) et {0?comparé|comparés} aux indicateurs signés ; {2} {2?entrée inaccessible, spéciale ou hors limite ignorée|entrées inaccessibles, spéciales ou hors limite ignorées}.",
        "{0} {0?Datei|Dateien} gelesen ({1}) und mit den signierten Indikatoren abgeglichen; {2} {2?unzugänglicher, spezieller oder über dem Limit liegender Eintrag|unzugängliche, spezielle oder über dem Limit liegende Einträge} ausgelassen.",
        "{0} {0?file letto|file letti} ({1}) e {0?confrontato|confrontati} con gli indicatori firmati; {2} {2?voce inaccessibile, speciale o oltre il limite omessa|voci inaccessibili, speciali o oltre il limite omesse}.",
        "{0} {0?ficheiro lido|ficheiros lidos} ({1}) e {0?comparado|comparados} com os indicadores assinados; {2} {2?entrada inacessível, especial ou acima do limite omitida|entradas inacessíveis, especiais ou acima do limite omitidas}.",
      ),
      ["n", "b", "n"],
    ],
  ],
  artifact_coverage: [
    [
      /^Some artifacts were not analyzed/,
      t(
        "Algunos archivos no se analizaron porque superaban los límites de seguridad del análisis.",
        "Some files were not analysed because they exceeded the scan’s safety limits.",
        "Certains fichiers n’ont pas été analysés car ils dépassaient les limites de sécurité de l’analyse.",
        "Einige Dateien wurden nicht analysiert, weil sie die Sicherheitsgrenzen der Analyse überschritten.",
        "Alcuni file non sono stati analizzati perché superavano i limiti di sicurezza dell’analisi.",
        "Alguns ficheiros não foram analisados porque excediam os limites de segurança da análise.",
      ),
    ],
  ],
  android_app_inventory: [
    [
      /^(\d+) installed packages \((\d+) user-installed\).*?(\d+) APK files hashed/s, // NOSONAR: short text written by the app
      t(
        "{0} {0?app instalada|apps instaladas} ({1} no {1?preinstalada|preinstaladas}) {0?comparada|comparadas} con identificadores de apps espía conocidas; {2} {2?archivo de instalación comparado|archivos de instalación comparados} con las huellas de malware y stalkerware conocidos.",
        "{0} installed {0?app|apps} ({1} not pre-installed) compared with known spy app identifiers; {2} install {2?file|files} compared with the fingerprints of known malware and stalkerware.",
        "{0} {0?application installée|applications installées} ({1} non {1?préinstallée|préinstallées}) {0?comparée|comparées} aux identifiants d’applications espionnes connues ; {2} {2?fichier d’installation comparé|fichiers d’installation comparés} aux empreintes de malwares et stalkerwares connus.",
        "{0} {0?installierte App|installierte Apps} ({1} nicht vorinstalliert) mit Kennungen bekannter Spionage-Apps abgeglichen; {2} {2?Installationsdatei|Installationsdateien} mit Fingerabdrücken bekannter Malware und Stalkerware verglichen.",
        "{0} {0?app installata|app installate} ({1} non {1?preinstallata|preinstallate}) {0?confrontata|confrontate} con gli identificativi di app spia note; {2} file di installazione {2?confrontato|confrontati} con le impronte di malware e stalkerware noti.",
        "{0} {0?app instalada|apps instaladas} ({1} não {1?pré-instalada|pré-instaladas}) {0?comparada|comparadas} com identificadores de apps de espionagem conhecidas; {2} {2?ficheiro de instalação comparado|ficheiros de instalação comparados} com as impressões de malware e stalkerware conhecidos.",
      ),
      ["n", "n", "n"],
    ],
  ],
  android_app_certificates: [
    [
      /^No app was installed from outside the stores/,
      t(
        "Ninguna app se instaló fuera de las tiendas, así que no había certificados de firma que leer. Las apps de las tiendas y las preinstaladas no se leen.",
        "No app was installed from outside the stores, so there was no signing certificate to read. Store and pre-installed apps are not read.",
        "Aucune application n’a été installée hors des boutiques : il n’y avait aucun certificat de signature à lire. Les applications des boutiques et préinstallées ne sont pas lues.",
        "Keine App wurde außerhalb der Stores installiert, daher gab es kein Signaturzertifikat zu lesen. Store- und vorinstallierte Apps werden nicht gelesen.",
        "Nessuna app è stata installata fuori dagli store, quindi non c’erano certificati di firma da leggere. Le app degli store e quelle preinstallate non vengono lette.",
        "Nenhuma app foi instalada fora das lojas, por isso não havia certificados de assinatura para ler. As apps das lojas e as pré-instaladas não são lidas.",
      ),
      [],
    ],
    [
      /^Signing certificates of (\d+) apps from outside the stores/,
      t(
        "Certificados de firma de {0} {0?app instalada|apps instaladas} fuera de las tiendas, leídos de su archivo de instalación y comparados con los de spyware y stalkerware conocidos y con los que publican sus desarrolladores. Las apps de las tiendas y las preinstaladas no se leyeron.",
        "Signing certificates of {0} {0?app|apps} installed from outside the stores, read from their install file and compared with those of known spyware and stalkerware and with those their developers publish. Store and pre-installed apps were not read.",
        "Certificats de signature de {0} {0?application installée|applications installées} hors des boutiques, lus dans leur fichier d’installation et comparés à ceux de logiciels espions et stalkerwares connus et à ceux que publient leurs développeurs. Les applications des boutiques et préinstallées n’ont pas été lues.",
        "Signaturzertifikate von {0} außerhalb der Stores {0?installierten App|installierten Apps}, aus ihrer Installationsdatei gelesen und mit denen bekannter Spyware und Stalkerware sowie den von ihren Entwicklern veröffentlichten verglichen. Store- und vorinstallierte Apps wurden nicht gelesen.",
        "Certificati di firma di {0} app {0?installata|installate} fuori dagli store, letti dal loro file di installazione e confrontati con quelli di spyware e stalkerware noti e con quelli pubblicati dai loro sviluppatori. Le app degli store e quelle preinstallate non sono state lette.",
        "Certificados de assinatura de {0} {0?app instalada|apps instaladas} fora das lojas, lidos do seu ficheiro de instalação e comparados com os de spyware e stalkerware conhecidos e com os que os seus programadores publicam. As apps das lojas e as pré-instaladas não foram lidas.",
      ),
      ["n"],
    ],
  ],
  android_network_snapshot: [
    [
      /^Open connections were not reviewed/,
      t(
        "No se revisaron las conexiones abiertas: no se pidió.",
        "Open connections were not reviewed: it was not requested.",
        "Les connexions ouvertes n’ont pas été examinées : ce n’était pas demandé.",
        "Offene Verbindungen wurden nicht geprüft: Dies wurde nicht angefordert.",
        "Le connessioni aperte non sono state controllate: non era stato richiesto.",
        "As ligações abertas não foram verificadas: não foi pedido.",
      ),
    ],
    [
      /^(\d+) public addresses/,
      t(
        "{0} {0?dirección pública|direcciones públicas} con conexiones abiertas, {0?comparada|comparadas} con servidores de spyware y stalkerware conocidos. Refleja solo las conexiones abiertas en ese momento.",
        "{0} public {0?address|addresses} with open connections, compared with known spyware and stalkerware servers. It shows only the connections open at that moment.",
        "{0} {0?adresse publique|adresses publiques} avec des connexions ouvertes, {0?comparée|comparées} aux serveurs de logiciels espions et stalkerwares connus. Seules les connexions ouvertes à ce moment-là apparaissent.",
        "{0} {0?öffentliche Adresse|öffentliche Adressen} mit offenen Verbindungen, abgeglichen mit Servern bekannter Spyware und Stalkerware. Erfasst nur die in diesem Moment offenen Verbindungen.",
        "{0} {0?indirizzo pubblico|indirizzi pubblici} con connessioni aperte, {0?confrontato|confrontati} con server di spyware e stalkerware noti. Mostra solo le connessioni aperte in quel momento.",
        "{0} {0?endereço público|endereços públicos} com ligações abertas, {0?comparado|comparados} com servidores de spyware e stalkerware conhecidos. Mostra apenas as ligações abertas nesse momento.",
      ),
      ["n"],
    ],
  ],
  android_security_patch: [
    [
      /last update: (\d{4}-\d{2}-\d{2})/,
      t(
        "El móvil lleva más de seis meses sin actualizaciones de seguridad (la última es del {0}). Instala la última actualización del sistema: un móvil desactualizado es más fácil de atacar, pero esto no es un indicio de spyware.",
        "The phone has had no security updates for more than six months (the last one is from {0}). Install the latest system update: an outdated phone is easier to attack, but this is not a sign of spyware.",
        "Le téléphone n’a reçu aucune mise à jour de sécurité depuis plus de six mois (la dernière date du {0}). Installez la dernière mise à jour du système : un téléphone obsolète est plus facile à attaquer, mais ce n’est pas un signe de logiciel espion.",
        "Das Smartphone hat seit mehr als sechs Monaten keine Sicherheitsupdates erhalten (das letzte ist vom {0}). Installieren Sie das neueste Systemupdate: Ein veraltetes Gerät ist leichter angreifbar, aber das ist kein Hinweis auf Spyware.",
        "Il telefono non riceve aggiornamenti di sicurezza da oltre sei mesi (l’ultimo è del {0}). Installa l’ultimo aggiornamento di sistema: un telefono non aggiornato è più facile da attaccare, ma non è un segno di spyware.",
        "O telemóvel está há mais de seis meses sem atualizações de segurança (a última é de {0}). Instale a atualização mais recente do sistema: um telemóvel desatualizado é mais fácil de atacar, mas isto não é um indício de spyware.",
      ),
      ["d"],
    ],
  ],
  mvt_alert_import: [
    [
      /^(\d+) alert output files parsed; (\d+) alerts returned/,
      t(
        "{0} {0?módulo|módulos} de MVT con resultados; {1} {1?alerta|alertas} en total, antes de separar las habituales.",
        "{0} MVT {0?module|modules} with results; {1} {1?alert|alerts} in total, before routine ones are set aside.",
        "{0} {0?module|modules} MVT avec des résultats ; {1} {1?alerte|alertes} au total, avant d’écarter les alertes courantes.",
        "{0} {0?MVT-Modul|MVT-Module} mit Ergebnissen; insgesamt {1} {1?Warnung|Warnungen}, bevor übliche ausgeblendet werden.",
        "{0} {0?modulo|moduli} MVT con risultati; {1} {1?avviso|avvisi} in totale, prima di escludere quelli abituali.",
        "{0} {0?módulo|módulos} do MVT com resultados; {1} {1?alerta|alertas} no total, antes de separar as habituais.",
      ),
      ["n", "n"],
    ],
  ],
  mvt_routine_alerts: [
    [
      /^(\d+) MVT heuristics omitted/,
      t(
        "{0} {0?aviso habitual|avisos habituales} en móviles sin infectar (actualizaciones de apps, servicios del fabricante, apps de tiendas, la propia depuración USB del análisis, las apps de TestFlight, el canal de betas de Apple, y la instalación o retirada de perfiles de configuración, que se revisan aparte) no se {0?muestra|muestran}. {0?No coincidía|Ninguno coincidía} con un indicador firmado.",
        "{0} {0?alert that is|alerts that are} common on phones that are not infected (app updates, the manufacturer’s services, store apps, the scan’s own USB debugging, apps from TestFlight, Apple’s beta channel, and configuration profiles being installed or removed, which are checked separately) {0?is|are} not shown. {0?It did not match|None matched} a signed indicator.",
        "{0} {0?alerte courante|alertes courantes} sur des téléphones sains (mises à jour d’applications, services du fabricant, applications des boutiques, le débogage USB de l’analyse elle-même, les apps de TestFlight, le canal bêta d’Apple, et l’installation ou la suppression de profils de configuration, vérifiés à part) {0?n’est pas affichée|ne sont pas affichées}. {0?Elle ne correspondait|Aucune ne correspondait} à un indicateur signé.",
        "{0} auf nicht infizierten Geräten {0?übliche Warnung|übliche Warnungen} (App-Updates, Herstellerdienste, Store-Apps, das USB-Debugging der Analyse selbst, Apps aus TestFlight, Apples Betakanal, und das Installieren oder Entfernen von Konfigurationsprofilen, die gesondert geprüft werden) {0?wird|werden} nicht angezeigt. {0?Sie entsprach keinem|Keine entsprach einem} signierten Indikator.",
        "{0} {0?avviso comune|avvisi comuni} sui telefoni non infetti (aggiornamenti delle app, servizi del produttore, app degli store, il debug USB dell’analisi stessa, le app di TestFlight, il canale beta di Apple, e l’installazione o rimozione di profili di configurazione, controllati a parte) non {0?viene mostrato|vengono mostrati}. {0?Non corrispondeva|Nessuno corrispondeva} a un indicatore firmato.",
        "{0} {0?alerta habitual|alertas habituais} em telemóveis sem infeção (atualizações de apps, serviços do fabricante, apps de lojas, a própria depuração USB da análise, as apps do TestFlight, o canal beta da Apple, e a instalação ou remoção de perfis de configuração, verificados à parte) não {0?é mostrado|são mostrados}. {0?Não correspondia|Nenhum correspondia} a um indicador assinado.",
      ),
      ["n"],
    ],
  ],
  ios_running_processes: [
    [
      /^(\d+) process\(es\) were running when the sysdiagnose was created on (\S+)\./,
      t(
        "{0} {0?proceso estaba|procesos estaban} en ejecución al crearse el sysdiagnose, el {1}. {0?Se comparó|Cada uno se comparó} con los indicadores firmados de procesos y rutas, y se comprobó si se ejecutaba desde carpetas inusuales.",
        "{0} {0?process was|processes were} running when the sysdiagnose was created, on {1}. {0?It|Each} was compared with the signed process and path indicators and checked for running from unusual folders.",
        "{0} processus {0?était|étaient} en cours d’exécution à la création du sysdiagnose, le {1}. {0?Il a été comparé|Chacun a été comparé} aux indicateurs signés de processus et de chemins, et vérifié pour une exécution depuis des dossiers inhabituels.",
        "{0} {0?Prozess lief|Prozesse liefen}, als die Sysdiagnose am {1} erstellt wurde. {0?Er|Jeder} wurde mit den signierten Prozess- und Pfadindikatoren abgeglichen und auf Ausführung aus ungewöhnlichen Ordnern geprüft.",
        "{0} {0?processo era|processi erano} in esecuzione quando è stato creato il sysdiagnose, il {1}. {0?È stato|Ognuno è stato} confrontato con gli indicatori firmati di processi e percorsi e controllato per l’esecuzione da cartelle insolite.",
        "{0} {0?processo estava|processos estavam} em execução quando o sysdiagnose foi criado, em {1}. {0?Foi|Cada um foi} comparado com os indicadores assinados de processos e caminhos e verificado quanto à execução a partir de pastas invulgares.",
      ),
      ["n", "d"],
    ],
    [
      /^(\d+) process\(es\) were running when the sysdiagnose was created\./,
      t(
        "{0} {0?proceso estaba|procesos estaban} en ejecución al crearse el sysdiagnose. {0?Se comparó|Cada uno se comparó} con los indicadores firmados de procesos y rutas, y se comprobó si se ejecutaba desde carpetas inusuales.",
        "{0} {0?process was|processes were} running when the sysdiagnose was created. {0?It|Each} was compared with the signed process and path indicators and checked for running from unusual folders.",
        "{0} processus {0?était|étaient} en cours d’exécution à la création du sysdiagnose. {0?Il a été comparé|Chacun a été comparé} aux indicateurs signés de processus et de chemins, et vérifié pour une exécution depuis des dossiers inhabituels.",
        "{0} {0?Prozess lief|Prozesse liefen}, als die Sysdiagnose erstellt wurde. {0?Er|Jeder} wurde mit den signierten Prozess- und Pfadindikatoren abgeglichen und auf Ausführung aus ungewöhnlichen Ordnern geprüft.",
        "{0} {0?processo era|processi erano} in esecuzione quando è stato creato il sysdiagnose. {0?È stato|Ognuno è stato} confrontato con gli indicatori firmati di processi e percorsi e controllato per l’esecuzione da cartelle insolite.",
        "{0} {0?processo estava|processos estavam} em execução quando o sysdiagnose foi criado. {0?Foi|Cada um foi} comparado com os indicadores assinados de processos e caminhos e verificado quanto à execução a partir de pastas invulgares.",
      ),
      ["n"],
    ],
  ],
  ios_lockdown_mode: [
    [
      /^Lockdown Mode is on/,
      t(
        "El Modo de aislamiento está activado: es la protección más fuerte de Apple contra el spyware mercenario.",
        "Lockdown Mode is on: Apple’s strongest protection against mercenary spyware.",
        "Le mode Isolement est activé : c’est la protection la plus forte d’Apple contre les logiciels espions mercenaires.",
        "Der Blockierungsmodus ist aktiviert: Apples stärkster Schutz gegen Söldner-Spyware.",
        "La modalità di isolamento è attiva: è la protezione più forte di Apple contro lo spyware mercenario.",
        "O Modo de Isolamento está ativo: é a proteção mais forte da Apple contra o spyware mercenário.",
      ),
    ],
    [
      /^Lockdown Mode is off/,
      t(
        "El Modo de aislamiento está desactivado. Si corres riesgo de spyware dirigido, puedes activarlo en Ajustes > Privacidad y seguridad.",
        "Lockdown Mode is off. If you are at risk of targeted spyware, you can turn it on in Settings > Privacy & Security.",
        "Le mode Isolement est désactivé. Si vous risquez d’être visé par un logiciel espion, vous pouvez l’activer dans Réglages > Confidentialité et sécurité.",
        "Der Blockierungsmodus ist deaktiviert. Wenn Sie gezielter Spyware ausgesetzt sein könnten, aktivieren Sie ihn unter Einstellungen > Datenschutz & Sicherheit.",
        "La modalità di isolamento è disattivata. Se rischi di essere preso di mira da spyware, puoi attivarla in Impostazioni > Privacy e sicurezza.",
        "O Modo de Isolamento está desativado. Se corre risco de spyware dirigido, pode ativá-lo em Definições > Privacidade e segurança.",
      ),
    ],
  ],
  network_vpn: [
    [
      /^The phone's traffic went through a VPN/,
      t(
        "El tráfico del móvil pasó por una VPN (WireGuard): sus destinos viajan cifrados dentro de ella y no se pudieron leer. Para revisarlos, desconecta la VPN mientras el análisis observa la red.",
        "The phone’s traffic went through a VPN (WireGuard): its destinations travel encrypted inside it and could not be read. To check them, disconnect the VPN while the scan observes the network.",
        "Le trafic du téléphone est passé par un VPN (WireGuard) : ses destinations y circulent chiffrées et n’ont pas pu être lues. Pour les vérifier, déconnectez le VPN pendant que l’analyse observe le réseau.",
        "Der Verkehr des Telefons lief über ein VPN (WireGuard): Seine Ziele sind darin verschlüsselt und konnten nicht gelesen werden. Um sie zu prüfen, trennen Sie das VPN, während die Analyse das Netzwerk beobachtet.",
        "Il traffico del telefono è passato da una VPN (WireGuard): le sue destinazioni viaggiano cifrate al suo interno e non è stato possibile leggerle. Per controllarle, disconnetti la VPN mentre l’analisi osserva la rete.",
        "O tráfego do telemóvel passou por uma VPN (WireGuard): os seus destinos viajam encriptados dentro dela e não foi possível lê-los. Para os verificar, desligue a VPN enquanto a análise observa a rede.",
      ),
    ],
  ],
  attack_sequence: [
    [
      /^(\d+) sequences/,
      t(
        "{0} {0?secuencia|secuencias} de una señal en Mensajes seguida en menos de una semana por código que iOS no ejecuta. Las señales sin hora no se ordenan; que no haya secuencia no descarta el spyware.",
        "{0} {0?sequence|sequences} of a sign in Messages followed within a week by code that iOS does not run. Signs without a time are not ordered; no sequence does not rule out spyware.",
        "{0} {0?séquence|séquences} d’un signe dans Messages suivi en moins d’une semaine par du code qu’iOS n’exécute pas. Les signes sans heure ne sont pas ordonnés ; l’absence de séquence n’exclut pas un logiciel espion.",
        "{0} {0?Ablauf|Abläufe} aus einem Hinweis in Nachrichten, auf den innerhalb einer Woche Code folgte, den iOS nicht ausführt. Hinweise ohne Uhrzeit werden nicht geordnet; kein Ablauf schließt Spyware nicht aus.",
        "{0} {0?sequenza|sequenze} di un segnale in Messaggi seguito entro una settimana da codice che iOS non esegue. I segnali senza orario non vengono ordinati; l’assenza di sequenze non esclude lo spyware.",
        "{0} {0?sequência|sequências} de um sinal nas Mensagens seguido em menos de uma semana por código que o iOS não executa. Os sinais sem hora não são ordenados; a ausência de sequência não exclui spyware.",
      ),
      ["n"],
    ],
  ],
  evidence_correlation: [
    [
      /^(\d+) distinct/,
      t(
        "{0} {0?par|pares} de eventos del móvil y de la red {0?comparte|comparten} un indicador firmado con menos de cinco minutos de diferencia. Que no haya correlación no descarta el spyware.",
        "{0} {0?pair|pairs} of phone and network events {0?shares|share} a signed indicator less than five minutes apart. No correlation does not rule out spyware.",
        "{0} {0?paire|paires} d’événements du téléphone et du réseau {0?partage|partagent} un indicateur signé à moins de cinq minutes d’écart. L’absence de corrélation n’exclut pas un logiciel espion.",
        "{0} {0?Paar|Paare} von Geräte- und Netzwerkereignissen {0?teilt|teilen} einen signierten Indikator im Abstand von weniger als fünf Minuten. Fehlende Korrelation schließt Spyware nicht aus.",
        "{0} {0?coppia|coppie} di eventi del telefono e della rete {0?condivide|condividono} un indicatore firmato a meno di cinque minuti di distanza. L’assenza di correlazione non esclude lo spyware.",
        "{0} {0?par|pares} de eventos do telemóvel e da rede {0?partilha|partilham} um indicador assinado com menos de cinco minutos de diferença. A ausência de correlação não exclui spyware.",
      ),
      ["n"],
    ],
  ],
  network_pcap: [
    [
      /^(\d+) device-attributed packets, (\d+) unique bidirectional flows.*?(\d+) packets not decoded/s, // NOSONAR: short text written by the app
      t(
        "{0} {0?paquete|paquetes} del móvil y {1} {1?conexión distinta|conexiones distintas} comparados con servidores de spyware conocidos; {2} {2?paquete no se pudo|paquetes no se pudieron} decodificar.",
        "{0} phone {0?packet|packets} and {1} distinct {1?connection|connections} compared with known spyware servers; {2} {2?packet|packets} could not be decoded.",
        "{0} {0?paquet|paquets} du téléphone et {1} {1?connexion distincte|connexions distinctes} comparés aux serveurs de logiciels espions connus ; {2} {2?paquet n’a pas pu être décodé|paquets n’ont pas pu être décodés}.",
        "{0} {0?Paket|Pakete} des Geräts und {1} {1?unterschiedliche Verbindung|unterschiedliche Verbindungen} mit bekannten Spyware-Servern abgeglichen; {2} {2?Paket konnte|Pakete konnten} nicht dekodiert werden.",
        "{0} {0?pacchetto|pacchetti} del telefono e {1} {1?connessione distinta|connessioni distinte} confrontati con server di spyware noti; {2} {2?pacchetto non decodificabile|pacchetti non decodificabili}.",
        "{0} {0?pacote|pacotes} do telemóvel e {1} {1?ligação distinta|ligações distintas} comparados com servidores de spyware conhecidos; {2} {2?pacote não pôde ser descodificado|pacotes não puderam ser descodificados}.",
      ),
      ["n", "n", "n"],
    ],
    [
      /^No traffic to or from the phone was captured/,
      t(
        "No se capturó tráfico del móvil, así que no había nada que comparar con servidores de spyware conocidos.",
        "No traffic to or from the phone was captured, so there was nothing to compare with known spyware servers.",
        "Aucun trafic du téléphone n’a été capturé : il n’y avait donc rien à comparer aux serveurs de logiciels espions connus.",
        "Es wurde kein Verkehr des Geräts erfasst, daher gab es nichts mit bekannten Spyware-Servern abzugleichen.",
        "Non è stato catturato traffico del telefono, quindi non c’era nulla da confrontare con server di spyware noti.",
        "Não foi capturado tráfego do telemóvel, por isso não havia nada a comparar com servidores de spyware conhecidos.",
      ),
    ],
    [
      /^Network observation was not requested/,
      t(
        "No se pidió observar la red o no está disponible para este móvil.",
        "Network observation was not requested or is not available for this phone.",
        "L’observation du réseau n’a pas été demandée ou n’est pas disponible pour ce téléphone.",
        "Die Netzwerkbeobachtung wurde nicht angefordert oder ist für dieses Gerät nicht verfügbar.",
        "L’osservazione della rete non è stata richiesta o non è disponibile per questo telefono.",
        "A observação da rede não foi pedida ou não está disponível para este telemóvel.",
      ),
    ],
  ],
  media_selection: [
    [
      /^(\d+) personal photo\/video/,
      t(
        "{0} {0?foto o vídeo personal no se guardó ni se analizó|fotos y vídeos personales no se guardaron ni se analizaron}. Se conservaron la estructura de la copia, las bases de datos y los adjuntos de mensajes y apps.",
        "{0} personal {0?photo or video was|photos and videos were} not stored or analysed. The backup structure, databases and message and app attachments were kept.",
        "{0} {0?photo ou vidéo personnelle n’a été ni stockée ni analysée|photos et vidéos personnelles n’ont été ni stockées ni analysées}. La structure de la sauvegarde, les bases de données et les pièces jointes ont été conservées.",
        "{0} {0?persönliches Foto oder Video wurde|persönliche Fotos und Videos wurden} weder gespeichert noch analysiert. Struktur des Backups, Datenbanken und Anhänge von Nachrichten und Apps blieben erhalten.",
        "{0} {0?foto o video personale non è stato salvato né analizzato|foto e video personali non sono stati salvati né analizzati}. Sono stati conservati la struttura del backup, i database e gli allegati di messaggi e app.",
        "{0} {0?foto ou vídeo pessoal não foi guardado nem analisado|fotos e vídeos pessoais não foram guardados nem analisados}. Mantiveram-se a estrutura da cópia, as bases de dados e os anexos de mensagens e apps.",
      ),
      ["n"],
    ],
  ],
  backup_decryption: [
    [
      /^The selected backup was unlocked locally/,
      t(
        "La copia de seguridad se desbloqueó en tu ordenador con la contraseña indicada. Los datos descifrados no salen de la sesión temporal.",
        "The backup was unlocked on your computer with the password you gave. Decrypted data never leaves the temporary session.",
        "La sauvegarde a été déverrouillée sur votre ordinateur avec le mot de passe indiqué. Les données déchiffrées ne quittent pas la session temporaire.",
        "Das Backup wurde auf Ihrem Computer mit dem angegebenen Passwort entsperrt. Entschlüsselte Daten verlassen die temporäre Sitzung nicht.",
        "Il backup è stato sbloccato sul tuo computer con la password indicata. I dati decifrati non lasciano la sessione temporanea.",
        "A cópia de segurança foi desbloqueada no seu computador com a palavra-passe indicada. Os dados desencriptados não saem da sessão temporária.",
      ),
    ],
  ],
  finding_limit: [
    [
      /./,
      t(
        "Solo se incluye una parte de los indicios: como máximo 500, con un límite de coincidencias en total y por archivo.",
        "Only part of the findings is included: at most 500, with a limit of matches in total and per file.",
        "Seule une partie des signaux est incluse : 500 au plus, avec une limite de correspondances au total et par fichier.",
        "Nur ein Teil der Hinweise ist enthalten: höchstens 500, mit einer Grenze für Treffer insgesamt und pro Datei.",
        "È inclusa solo una parte degli indizi: al massimo 500, con un limite di corrispondenze in totale e per file.",
        "Só é incluída uma parte dos indícios: no máximo 500, com um limite de correspondências no total e por ficheiro.",
      ),
    ],
  ],
  mvt_alert_limit: [
    [
      /./,
      t(
        "Solo se incluyen los primeros 500 indicios.",
        "Only the first 500 findings are included.",
        "Seuls les 500 premiers signaux sont inclus.",
        "Nur die ersten 500 Hinweise sind enthalten.",
        "Sono inclusi solo i primi 500 indizi.",
        "Só são incluídos os primeiros 500 indícios.",
      ),
    ],
  ],
};
const DNS: Rule[] = [
  [
    /Private DNS uses (\S+), compared/,
    t(
      "DNS privado: {0}, comparado con servidores de spyware conocidos.",
      "Private DNS: {0}, compared with known spyware servers.",
      "DNS privé : {0}, comparé aux serveurs de logiciels espions connus.",
      "Privates DNS: {0}, mit bekannten Spyware-Servern abgeglichen.",
      "DNS privato: {0}, confrontato con server di spyware noti.",
      "DNS privado: {0}, comparado com servidores de spyware conhecidos.",
    ),
    ["raw"],
  ],
  [
    /Private DNS uses Enigm DNS\./,
    t(
      "DNS privado: Enigm DNS.",
      "Private DNS: Enigm DNS.",
      "DNS privé : Enigm DNS.",
      "Privates DNS: Enigm DNS.",
      "DNS privato: Enigm DNS.",
      "DNS privado: Enigm DNS.",
    ),
  ],
  [
    /Private DNS is off\./,
    t(
      "DNS privado desactivado.",
      "Private DNS is off.",
      "DNS privé désactivé.",
      "Privates DNS ist aus.",
      "DNS privato disattivato.",
      "DNS privado desativado.",
    ),
  ],
  [
    /Private DNS is automatic/,
    t(
      "DNS privado automático.",
      "Private DNS is automatic.",
      "DNS privé automatique.",
      "Privates DNS automatisch.",
      "DNS privato automatico.",
      "DNS privado automático.",
    ),
  ],
  [
    /A global HTTP proxy is set\./,
    t(
      "Hay un proxy de red configurado.",
      "A network proxy is set.",
      "Un proxy réseau est configuré.",
      "Ein Netzwerk-Proxy ist eingerichtet.",
      "È configurato un proxy di rete.",
      "Há um proxy de rede configurado.",
    ),
  ],
  [
    /No global HTTP proxy\./,
    t(
      "Sin proxy de red.",
      "No network proxy.",
      "Aucun proxy réseau.",
      "Kein Netzwerk-Proxy.",
      "Nessun proxy di rete.",
      "Sem proxy de rede.",
    ),
  ],
];

function apply(rule: Rule, match: RegExpMatchArray, language: Language) {
  const kinds = rule[2] ?? [];
  const values = match.slice(1).map((value, i) =>
    kinds[i] === "n"
      ? num(value, language)
      : kinds[i] === "b"
        ? bytes(value, language)
        : kinds[i] === "d"
          ? day(value, language)
          : kinds[i] === "s"
            ? Number(value).toLocaleString(language, {
                maximumFractionDigits: 1,
              })
            : value,
  );
  return fmt(rule[1][language], values);
}

/** An MVT module's coverage (`Extraction: …; indicator matching: …`), and
 *  why it was skipped when the copy held nothing for it to read. */
function mvtCoverage(id: string, detail: string, language: Language) {
  const match = /^Extraction: (\w+); indicator matching: (\w+)\./.exec(detail);
  if (match) {
    const state = (s: string) => STATE[s]?.[language] ?? s;
    return (
      fmt(
        t(
          "Extracción: {0}. Comparación con indicadores: {1}.",
          "Extraction: {0}. Indicator matching: {1}.",
          "Extraction : {0}. Comparaison aux indicateurs : {1}.",
          "Extraktion: {0}. Indikatorabgleich: {1}.",
          "Estrazione: {0}. Confronto con gli indicatori: {1}.",
          "Extração: {0}. Comparação com indicadores: {1}.",
        )[language],
        [state(match[1]), state(match[2])],
      ) + (match[1] === "skipped" ? skippedBecause(id, language) : "")
    );
  }
  return null;
}
/** A check that could not run reports why with a code; people read a
 *  sentence, never the code. */
const CODES: Array<[RegExp, T]> = [
  [
    /^engine_isolation_failed$/,
    t(
      "No se pudo ejecutar aislado del resto del ordenador, así que no se ejecutó. Si la app está en una carpeta creada por un administrador, muévela a una tuya, como Descargas, y vuelve a analizar.",
      "It could not run isolated from the rest of the computer, so it did not run. If the app is in a folder an administrator created, move it to one of yours, such as Downloads, and scan again.",
      "Impossible de l’exécuter isolé du reste de l’ordinateur : il n’a donc pas été exécuté. Si l’app se trouve dans un dossier créé par un administrateur, déplacez-la dans l’un des vôtres, comme Téléchargements, et relancez l’analyse.",
      "Es ließ sich nicht vom übrigen Computer isoliert ausführen und wurde daher nicht ausgeführt. Liegt die App in einem Ordner, den ein Administrator angelegt hat, verschieben Sie sie in einen eigenen, etwa Downloads, und scannen Sie erneut.",
      "Non è stato possibile eseguirlo isolato dal resto del computer, quindi non è stato eseguito. Se l’app si trova in una cartella creata da un amministratore, spostala in una tua, come Download, e ripeti l’analisi.",
      "Não foi possível executá-lo isolado do resto do computador, por isso não foi executado. Se a app estiver numa pasta criada por um administrador, move-a para uma tua, como Transferências, e analisa de novo.",
    ),
  ],
  [
    /^engine_(not_installed|integrity_failed|manifest_invalid|unreadable|permissions_invalid|version_unsupported)$/,
    t(
      "Falta una herramienta de análisis de la app o ha cambiado. Descarga de nuevo la app desde scan.enigm.io.",
      "One of the app's analysis tools is missing or has changed. Download the app again from scan.enigm.io.",
      "Un outil d’analyse de l’app manque ou a été modifié. Téléchargez à nouveau l’app depuis scan.enigm.io.",
      "Ein Analysewerkzeug der App fehlt oder wurde verändert. Laden Sie die App erneut von scan.enigm.io herunter.",
      "Manca uno strumento di analisi dell’app o è stato modificato. Scarica di nuovo l’app da scan.enigm.io.",
      "Falta uma ferramenta de análise da app ou foi alterada. Transfere de novo a app em scan.enigm.io.",
    ),
  ],
  [
    /^engine_timeout$/,
    t(
      "Tardó más del tiempo máximo y se detuvo.",
      "It took longer than the time allowed and was stopped.",
      "Il a dépassé le temps autorisé et a été arrêté.",
      "Es dauerte länger als erlaubt und wurde angehalten.",
      "Ha superato il tempo massimo ed è stato interrotto.",
      "Demorou mais do que o tempo máximo e foi interrompido.",
    ),
  ],
  [
    /^[a-z][a-z0-9]*(_[a-z0-9]+)+$/,
    t(
      "No se pudo completar.",
      "It could not be completed.",
      "Il n’a pas pu être mené à bien.",
      "Es konnte nicht abgeschlossen werden.",
      "Non è stato possibile completarlo.",
      "Não foi possível concluí-lo.",
    ),
  ],
];

export function checkDetail(id: string, whole: string, language: Language) {
  const { detail, gap } = splitGap(whole, language);
  return detailText(id, detail, language) + gap;
}
const numbers = (match: RegExpExecArray, language: Language) =>
  match.slice(1).map((v) => (/^\d+$/.test(v) ? num(v, language) : v));
function detailText(id: string, detail: string, language: Language) {
  const code = CODES.find(([pattern]) => pattern.test(detail));
  if (code) return code[1][language];
  if (id === "android_network_settings") {
    const parts = DNS.map((rule) => {
      const match = rule[0].exec(detail);
      return match ? apply(rule, match, language) : null;
    }).filter(Boolean);
    return parts.length ? parts.join(" ") : detail;
  }
  const sentences = (GAP_SENTENCES[id] ?? [])
    .map(([pattern, tr]) => {
      const match = pattern.exec(detail);
      return match && fmt(tr[language], numbers(match, language));
    })
    .filter(Boolean);
  if (sentences.length) return sentences.join(" ");
  if (id.startsWith("mvt_") && !NAMES[id]) {
    const coverage = mvtCoverage(id, detail, language);
    if (coverage) return coverage;
  }
  for (const rule of DETAILS[id] ?? []) {
    const match = rule[0].exec(detail);
    if (match) return apply(rule, match, language);
  }
  for (const [pattern, tr] of [
    ...(GAP_DETAILS[id] ?? []),
    ...(EXTRA_DETAILS[id] ?? []),
  ]) {
    const match = pattern.exec(detail);
    if (match) return fmt(tr[language], numbers(match, language));
  }
  // Sentences any check can give (a check skipped for want of data).
  return nativeText(detail, language);
}

/** Recommendations and limitations written by the app. */
const TEXTS: Rule[] = [
  [
    /^Preserve the report and consult a qualified incident responder before modifying the device\.$/,
    t(
      "Conserva este informe y consulta con un especialista en respuesta a incidentes antes de tocar el móvil.",
      "Keep this report and consult a qualified incident responder before changing anything on the phone.",
      "Conservez ce rapport et consultez un spécialiste de la réponse aux incidents avant de modifier le téléphone.",
      "Bewahren Sie diesen Bericht auf und wenden Sie sich an eine Fachperson für Vorfallsreaktion, bevor Sie am Gerät etwas ändern.",
      "Conserva questo rapporto e consulta uno specialista di risposta agli incidenti prima di modificare il telefono.",
      "Guarde este relatório e consulte um especialista em resposta a incidentes antes de alterar o telemóvel.",
    ),
  ],
  [
    /^Preserve the evidence and obtain expert review before taking destructive action\.$/,
    t(
      "Conserva las pruebas y pide una revisión experta antes de borrar o restaurar nada.",
      "Keep the evidence and get an expert review before deleting or restoring anything.",
      "Conservez les preuves et faites-les examiner par un expert avant de supprimer ou de restaurer quoi que ce soit.",
      "Bewahren Sie die Beweise auf und lassen Sie sie prüfen, bevor Sie etwas löschen oder zurücksetzen.",
      "Conserva le prove e chiedi una revisione esperta prima di cancellare o ripristinare qualsiasi cosa.",
      "Guarde as provas e peça uma revisão especializada antes de apagar ou restaurar o que quer que seja.",
    ),
  ],
  [
    /^Check whether you recognise this app or setting\. If you do not, review it with an expert\.$/,
    t(
      "Comprueba si reconoces esta app o este ajuste. Si no, revísalo con un experto.",
      "Check whether you recognise this app or setting. If you don’t, review it with an expert.",
      "Vérifiez si vous reconnaissez cette application ou ce réglage. Sinon, faites-le examiner par un expert.",
      "Prüfen Sie, ob Sie diese App oder Einstellung kennen. Wenn nicht, lassen Sie sie von einer Fachperson prüfen.",
      "Verifica se riconosci questa app o impostazione. In caso contrario, falla esaminare da un esperto.",
      "Confirme se reconhece esta app ou definição. Se não, reveja-a com um especialista.",
    ),
  ],
  [
    /^Check that you recognise every app listed\. Uninstall any you did not install yourself\.$/,
    t(
      "Comprueba que reconoces todas las apps de la lista. Desinstala las que no hayas instalado tú.",
      "Check that you recognise every app listed. Uninstall any you did not install yourself.",
      "Vérifiez que vous reconnaissez chaque application de la liste. Désinstallez celles que vous n’avez pas installées vous-même.",
      "Prüfen Sie, ob Sie jede aufgeführte App kennen. Deinstallieren Sie alle, die Sie nicht selbst installiert haben.",
      "Verifica di riconoscere ogni app dell’elenco. Disinstalla quelle che non hai installato tu.",
      "Confirme que reconhece todas as apps da lista. Desinstale as que não foram instaladas por si.",
    ),
  ],
  [
    /^If you did not set this proxy, remove it in the network settings and review the device with an expert\.$/,
    t(
      "Si no configuraste tú este proxy, quítalo en los ajustes de red y revisa el móvil con un experto.",
      "If you did not set this proxy, remove it in the network settings and have the phone reviewed by an expert.",
      "Si vous n’avez pas configuré ce proxy, supprimez-le dans les réglages réseau et faites examiner le téléphone par un expert.",
      "Wenn Sie diesen Proxy nicht eingerichtet haben, entfernen Sie ihn in den Netzwerkeinstellungen und lassen Sie das Gerät prüfen.",
      "Se non hai impostato tu questo proxy, rimuovilo dalle impostazioni di rete e fai controllare il telefono da un esperto.",
      "Se não configurou este proxy, remova-o nas definições de rede e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Published indicator, without a publication date from its source\. Historical infrastructure may have changed ownership\. A match alone does not prove infection\.$/,
    t(
      "Indicador publicado, sin fecha de publicación en su fuente. La infraestructura antigua puede haber cambiado de dueño: una coincidencia por sí sola no prueba una infección.",
      "Published indicator, without a publication date from its source. Old infrastructure may have changed hands: a match alone does not prove infection.",
      "Indicateur publié, sans date de publication dans sa source. L’ancienne infrastructure peut avoir changé de propriétaire : une correspondance seule ne prouve pas une infection.",
      "Veröffentlichter Indikator, ohne Veröffentlichungsdatum in der Quelle. Alte Infrastruktur kann den Besitzer gewechselt haben: Ein Treffer allein beweist keine Infektion.",
      "Indicatore pubblicato, senza data di pubblicazione nella fonte. La vecchia infrastruttura può aver cambiato proprietario: una corrispondenza da sola non prova un’infezione.",
      "Indicador publicado, sem data de publicação na fonte. A infraestrutura antiga pode ter mudado de dono: uma correspondência por si só não prova uma infeção.",
    ),
    [],
  ],
  [
    /^Published indicator, without a publication date from its source\. Monitoring apps \(watchware\)/,
    t(
      "Indicador publicado, sin fecha de publicación en su fuente. Las apps de monitorización (watchware), como las de control parental o para compartir la ubicación, suelen instalarse a sabiendas; también se usan para seguir a alguien sin su consentimiento.",
      "Published indicator, without a publication date from its source. Monitoring apps (watchware) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent.",
      "Indicateur publié, sans date de publication dans sa source. Les applications de surveillance (watchware), comme le contrôle parental ou le partage de position, sont souvent installées en connaissance de cause ; elles servent aussi à suivre quelqu’un sans son consentement.",
      "Veröffentlichter Indikator, ohne Veröffentlichungsdatum in der Quelle. Überwachungs-Apps (Watchware) wie Kindersicherungen oder Standortfreigabe werden oft bewusst installiert; sie werden aber auch genutzt, um Menschen ohne ihre Zustimmung zu verfolgen.",
      "Indicatore pubblicato, senza data di pubblicazione nella fonte. Le app di monitoraggio (watchware), come il controllo parentale o la condivisione della posizione, sono spesso installate consapevolmente; servono anche a seguire qualcuno senza il suo consenso.",
      "Indicador publicado, sem data de publicação na fonte. As apps de monitorização (watchware), como as de controlo parental ou de partilha de localização, costumam ser instaladas conscientemente; também são usadas para seguir alguém sem o seu consentimento.",
    ),
    [],
  ],
  [
    /^Published indicator of (.+?), without a publication date from its source\. Historical infrastructure may have changed ownership\. A match alone does not prove infection\.$/,
    t(
      "Indicador publicado de {0}, sin fecha de publicación en su fuente. La infraestructura antigua puede haber cambiado de dueño: una coincidencia por sí sola no prueba una infección.",
      "Published indicator of {0}, without a publication date from its source. Old infrastructure may have changed hands: a match alone does not prove infection.",
      "Indicateur publié de {0}, sans date de publication dans sa source. L’ancienne infrastructure peut avoir changé de propriétaire : une correspondance seule ne prouve pas une infection.",
      "Veröffentlichter Indikator für {0}, ohne Veröffentlichungsdatum in der Quelle. Alte Infrastruktur kann den Besitzer gewechselt haben: Ein Treffer allein beweist keine Infektion.",
      "Indicatore pubblicato di {0}, senza data di pubblicazione nella fonte. La vecchia infrastruttura può aver cambiato proprietario: una corrispondenza da sola non prova un’infezione.",
      "Indicador publicado de {0}, sem data de publicação na fonte. A infraestrutura antiga pode ter mudado de dono: uma correspondência por si só não prova uma infeção.",
    ),
    ["raw"],
  ],
  [
    /^Published indicator of (.+?), without a publication date from its source\. Monitoring apps \(watchware\) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent\.$/,
    t(
      "Indicador publicado de {0}, sin fecha de publicación en su fuente. Las apps de monitorización (watchware), como las de control parental o para compartir la ubicación, suelen instalarse a sabiendas; también se usan para seguir a alguien sin su consentimiento.",
      "Published indicator of {0}, without a publication date from its source. Monitoring apps (watchware) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent.",
      "Indicateur publié de {0}, sans date de publication dans sa source. Les applications de surveillance (watchware), comme le contrôle parental ou le partage de position, sont souvent installées en connaissance de cause ; elles servent aussi à suivre quelqu’un sans son consentement.",
      "Veröffentlichter Indikator für {0}, ohne Veröffentlichungsdatum in der Quelle. Überwachungs-Apps (Watchware) wie Kindersicherungen oder Standortfreigabe werden oft bewusst installiert; sie werden aber auch genutzt, um Menschen ohne ihre Zustimmung zu verfolgen.",
      "Indicatore pubblicato di {0}, senza data di pubblicazione nella fonte. Le app di monitoraggio (watchware), come il controllo parentale o la condivisione della posizione, sono spesso installate consapevolmente; servono anche a seguire qualcuno senza il suo consenso.",
      "Indicador publicado de {0}, sem data de publicação na fonte. As apps de monitorização (watchware), como as de controlo parental ou de partilha de localização, costumam ser instaladas conscientemente; também são usadas para seguir alguém sem o seu consentimento.",
    ),
    ["raw"],
  ],
  [
    /^Published indicator: (.+?)\. Monitoring apps \(watchware\) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent\.$/,
    t(
      "Indicador publicado el {0}. Las apps de monitorización (watchware), como las de control parental o para compartir la ubicación, suelen instalarse a sabiendas; también se usan para seguir a alguien sin su consentimiento.",
      "Indicator published on {0}. Monitoring apps (watchware) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent.",
      "Indicateur publié le {0}. Les applications de surveillance (watchware), comme le contrôle parental ou le partage de position, sont souvent installées en connaissance de cause ; elles servent aussi à suivre quelqu’un sans son consentement.",
      "Indikator veröffentlicht am {0}. Überwachungs-Apps (Watchware) wie Kindersicherungen oder Standortfreigabe werden oft bewusst installiert; sie werden aber auch genutzt, um Menschen ohne ihre Zustimmung zu verfolgen.",
      "Indicatore pubblicato il {0}. Le app di monitoraggio (watchware), come il controllo parentale o la condivisione della posizione, sono spesso installate consapevolmente; servono anche a seguire qualcuno senza il suo consenso.",
      "Indicador publicado a {0}. As apps de monitorização (watchware), como as de controlo parental ou de partilha de localização, costumam ser instaladas conscientemente; também são usadas para seguir alguém sem o seu consentimento.",
    ),
    ["d"],
  ],
  [
    /^Published indicator: (.+?)\. Historical infrastructure may have changed ownership\. A match alone does not prove infection\.$/,
    t(
      "Indicador publicado el {0}. La infraestructura antigua puede haber cambiado de dueño: una coincidencia por sí sola no prueba una infección.",
      "Indicator published on {0}. Old infrastructure may have changed hands: a match alone does not prove infection.",
      "Indicateur publié le {0}. L’ancienne infrastructure peut avoir changé de propriétaire : une correspondance seule ne prouve pas une infection.",
      "Indikator veröffentlicht am {0}. Alte Infrastruktur kann den Besitzer gewechselt haben: Ein Treffer allein beweist keine Infektion.",
      "Indicatore pubblicato il {0}. La vecchia infrastruttura può aver cambiato proprietario: una corrispondenza da sola non prova un’infezione.",
      "Indicador publicado a {0}. A infraestrutura antiga pode ter mudado de dono: uma correspondência por si só não prova uma infeção.",
    ),
    ["d"],
  ],
  [
    /^MVT alert (matching a signed indicator, )?reproduced with its original severity\./,
    t(
      "Alerta de MVT que coincide con un indicador firmado, con su criticidad original. Una coincidencia no confirma por sí sola una infección.",
      "MVT alert matching a signed indicator, with its original severity. A match does not confirm an infection on its own.",
      "Alerte MVT correspondant à un indicateur signé, avec sa criticité d’origine. Une correspondance ne confirme pas à elle seule une infection.",
      "MVT-Warnung, die einem signierten Indikator entspricht, mit ihrer ursprünglichen Schwere. Ein Treffer allein bestätigt keine Infektion.",
      "Avviso MVT corrispondente a un indicatore firmato, con la sua gravità originale. Una corrispondenza da sola non conferma un’infezione.",
      "Alerta do MVT que corresponde a um indicador assinado, com a sua gravidade original. Uma correspondência não confirma por si só uma infeção.",
    ),
  ],
  [
    /^MVT heuristic without a known spyware or stalkerware indicator/,
    t(
      "Aviso de MVT sin indicador de spyware conocido. Señala ajustes o apps que conviene revisar y es habitual en móviles sin infectar.",
      "MVT alert with no known spyware indicator. It points at settings or apps worth reviewing and is common on phones that are not infected.",
      "Alerte MVT sans indicateur de logiciel espion connu. Elle signale des réglages ou des applications à vérifier et est fréquente sur des téléphones sains.",
      "MVT-Warnung ohne bekannten Spyware-Indikator. Sie weist auf prüfenswerte Einstellungen oder Apps hin und ist auf nicht infizierten Geräten häufig.",
      "Avviso MVT senza indicatori di spyware noti. Segnala impostazioni o app da verificare ed è comune su telefoni non infetti.",
      "Alerta do MVT sem indicador de spyware conhecido. Aponta definições ou apps que convém rever e é habitual em telemóveis sem infeção.",
    ),
  ],
  [
    /^Installing outside an app store is common for legitimate apps too/,
    t(
      "Instalar fuera de una tienda también es habitual con apps legítimas. Es un punto a revisar, no un indicio de infección.",
      "Installing outside an app store is common for legitimate apps too. This is a point to review, not a sign of infection.",
      "L’installation hors boutique est aussi courante pour des applications légitimes. C’est un point à vérifier, pas un signe d’infection.",
      "Auch seriöse Apps werden oft außerhalb eines Stores installiert. Das ist ein Prüfpunkt, kein Hinweis auf eine Infektion.",
      "Installare fuori da uno store è comune anche per app legittime. È un punto da verificare, non un segno di infezione.",
      "Instalar fora de uma loja também é habitual em apps legítimas. É um ponto a rever, não um indício de infeção.",
    ),
  ],
  [
    /^Some workplaces configure proxies on purpose/,
    t(
      "Algunas empresas configuran un proxy a propósito, pero el malware también puede usarlo para interceptar el tráfico.",
      "Some workplaces set a proxy on purpose, but malware can also use one to intercept traffic.",
      "Certaines entreprises configurent un proxy volontairement, mais un malware peut aussi s’en servir pour intercepter le trafic.",
      "Manche Arbeitgeber richten bewusst einen Proxy ein, doch auch Malware kann ihn nutzen, um Datenverkehr abzufangen.",
      "Alcune aziende configurano un proxy di proposito, ma anche un malware può usarlo per intercettare il traffico.",
      "Algumas empresas configuram um proxy de propósito, mas o malware também o pode usar para intercetar o tráfego.",
    ),
  ],
  [
    /^Binary artifact interpretation requires MVT/,
    t(
      "Para interpretar archivos binarios hace falta MVT o un analizador compatible: la búsqueda en texto no lee copias cifradas, bases SQLite ni archivos comprimidos.",
      "Binary files need MVT or a compatible parser: plain text search cannot read encrypted backups, SQLite databases or compressed archives.",
      "Les fichiers binaires nécessitent MVT ou un analyseur compatible : la recherche textuelle ne lit pas les sauvegardes chiffrées, les bases SQLite ni les archives compressées.",
      "Binärdateien benötigen MVT oder einen kompatiblen Parser: Die Textsuche liest keine verschlüsselten Backups, SQLite-Datenbanken oder komprimierten Archive.",
      "I file binari richiedono MVT o un analizzatore compatibile: la ricerca testuale non legge backup cifrati, database SQLite né archivi compressi.",
      "Os ficheiros binários precisam do MVT ou de um analisador compatível: a pesquisa de texto não lê cópias encriptadas, bases SQLite nem arquivos comprimidos.",
    ),
  ],
  [
    /^Cleanup refers only to the temporary workspace/,
    t(
      "La limpieza se refiere solo al espacio temporal del análisis. Las pruebas que elegiste y los informes descargados se conservan, y el borrado no equivale a un borrado seguro.",
      "Cleanup refers only to the scan’s temporary workspace. Evidence you selected and downloaded reports are kept, and deletion is not secure erasure.",
      "Le nettoyage concerne uniquement l’espace temporaire de l’analyse. Les preuves choisies et les rapports téléchargés sont conservés, et la suppression n’est pas un effacement sécurisé.",
      "Die Bereinigung betrifft nur den temporären Arbeitsbereich. Ausgewählte Beweise und heruntergeladene Berichte bleiben erhalten; Löschen ist kein sicheres Überschreiben.",
      "La pulizia riguarda solo lo spazio temporaneo dell’analisi. Le prove scelte e i rapporti scaricati restano, e l’eliminazione non è una cancellazione sicura.",
      "A limpeza refere-se apenas ao espaço temporário da análise. As provas escolhidas e os relatórios descarregados mantêm-se, e apagar não é um apagamento seguro.",
    ),
  ],
  [
    /^MVT exit success does not prove all artifact modules completed/,
    t(
      "Que MVT termine bien no garantiza que todos sus módulos se completaran: los datos cifrados, ausentes o no compatibles pueden quedar sin analizar.",
      "MVT finishing successfully does not mean every module completed: encrypted, missing or unsupported data may be skipped.",
      "La réussite de MVT ne garantit pas que tous ses modules aient abouti : les données chiffrées, absentes ou non prises en charge peuvent être ignorées.",
      "Ein erfolgreicher MVT-Lauf heißt nicht, dass alle Module abgeschlossen wurden: Verschlüsselte, fehlende oder nicht unterstützte Daten können übersprungen werden.",
      "Il completamento di MVT non garantisce che tutti i moduli siano andati a buon fine: dati cifrati, mancanti o non supportati possono essere saltati.",
      "O MVT terminar bem não garante que todos os módulos foram concluídos: dados encriptados, ausentes ou não suportados podem ficar por analisar.",
    ),
  ],
  [
    /^Personal photo\/video payloads in recognized library paths/,
    t(
      "Las fotos y vídeos personales de la biblioteca no se guardaron ni se analizaron; sí sus metadatos y los adjuntos que pueden ser relevantes. No es una copia completa del móvil.",
      "Personal photos and videos in the library were not stored or analysed; their metadata and possibly relevant attachments were. This is not a complete backup of the phone.",
      "Les photos et vidéos personnelles de la photothèque n’ont été ni stockées ni analysées ; leurs métadonnées et les pièces jointes pertinentes l’ont été. Ce n’est pas une sauvegarde complète.",
      "Persönliche Fotos und Videos der Mediathek wurden weder gespeichert noch analysiert, wohl aber Metadaten und möglicherweise relevante Anhänge. Kein vollständiges Backup.",
      "Foto e video personali della libreria non sono stati salvati né analizzati; i metadati e gli allegati potenzialmente rilevanti sì. Non è un backup completo.",
      "As fotos e vídeos pessoais da biblioteca não foram guardados nem analisados; os metadados e anexos possivelmente relevantes sim. Não é uma cópia completa.",
    ),
  ],
  [
    /^The evidence copy stopped at a safety limit/,
    t(
      "La copia de las pruebas se detuvo en un límite de seguridad: solo se analizó la parte copiada.",
      "The evidence copy stopped at a safety limit: only the copied part was analysed.",
      "La copie des preuves s’est arrêtée à une limite de sécurité : seule la partie copiée a été analysée.",
      "Die Beweiskopie stoppte an einer Sicherheitsgrenze: Nur der kopierte Teil wurde analysiert.",
      "La copia delle prove si è fermata a un limite di sicurezza: è stata analizzata solo la parte copiata.",
      "A cópia das provas parou num limite de segurança: só a parte copiada foi analisada.",
    ),
  ],
];

export function nativeText(value: string, language: Language) {
  for (const rule of TEXTS) {
    const match = rule[0].exec(value);
    if (match) return apply(rule, match, language);
  }
  for (const [pattern, tr] of EXTRA_TEXTS) {
    const match = pattern.exec(value);
    if (match) return fmt(tr[language], match.slice(1));
  }
  return value;
}

/** Evidence lines from Enigm and MVT; identifiers are kept exactly. */
const EVIDENCE: Rule[] = [
  [
    /^(.+): at least (\d+) different known spyware domains or addresses in one file \(for example (.+)\)$/s,
    t(
      "{0}: al menos {1} dominios o direcciones de spyware conocidos distintos en un mismo archivo (por ejemplo, {2})",
      "{0}: at least {1} different known spyware domains or addresses in one file (for example {2})",
      "{0} : au moins {1} domaines ou adresses de logiciels espions connus différents dans un même fichier (par exemple {2})",
      "{0}: mindestens {1} verschiedene bekannte Spyware-Domains oder -Adressen in einer Datei (zum Beispiel {2})",
      "{0}: almeno {1} domini o indirizzi di spyware noti diversi in uno stesso file (ad esempio {2})",
      "{0}: pelo menos {1} domínios ou endereços de spyware conhecidos diferentes num mesmo ficheiro (por exemplo, {2})",
    ),
    ["raw", "n", "raw"],
  ],
  [
    /^(.+): (\d+) different known spyware domains or addresses in one file \(for example (.+)\)$/s,
    t(
      "{0}: {1} dominios o direcciones de spyware conocidos distintos en un mismo archivo (por ejemplo, {2})",
      "{0}: {1} different known spyware domains or addresses in one file (for example {2})",
      "{0} : {1} domaines ou adresses de logiciels espions connus différents dans un même fichier (par exemple {2})",
      "{0}: {1} verschiedene bekannte Spyware-Domains oder -Adressen in einer Datei (zum Beispiel {2})",
      "{0}: {1} domini o indirizzi di spyware noti diversi in uno stesso file (ad esempio {2})",
      "{0}: {1} domínios ou endereços de spyware conhecidos diferentes num mesmo ficheiro (por exemplo, {2})",
    ),
    ["raw", "n", "raw"],
  ],
  [
    /^(\d+) connections to (.+) \(port (\d+)\) about every (\d+) seconds$/s,
    t(
      "{0} conexiones a {1} (puerto {2}) cada {3} segundos aproximadamente",
      "{0} connections to {1} (port {2}) about every {3} seconds",
      "{0} connexions vers {1} (port {2}) environ toutes les {3} secondes",
      "{0} Verbindungen zu {1} (Port {2}) etwa alle {3} Sekunden",
      "{0} connessioni a {1} (porta {2}) circa ogni {3} secondi",
      "{0} ligações a {1} (porta {2}) a cada {3} segundos, aproximadamente",
    ),
    ["n", "raw", "raw", "n"],
  ],
  [
    /^(.+) sent (\d+) MB in the background$/s,
    t(
      "{0} envió {1} MB en segundo plano",
      "{0} sent {1} MB in the background",
      "{0} a envoyé {1} Mo en arrière-plan",
      "{0} hat {1} MB im Hintergrund gesendet",
      "{0} ha inviato {1} MB in background",
      "{0} enviou {1} MB em segundo plano",
    ),
    ["raw", "n"],
  ],
  [
    /^Found accessibility service:? "?([^"(]+?)"?(?: \([^)]*\))?$/s,
    t(
      "Servicio de accesibilidad activo: {0}",
      "Active accessibility service: {0}",
      "Service d’accessibilité actif : {0}",
      "Aktiver Bedienungshilfen-Dienst: {0}",
      "Servizio di accessibilità attivo: {0}",
      "Serviço de acessibilidade ativo: {0}",
    ),
    ["raw"],
  ],
  [
    /^"(.+?) = (.*)" \((.+)\)$/s,
    t(
      "Ajuste {0} = {1} ({2})",
      "Setting {0} = {1} ({2})",
      "Réglage {0} = {1} ({2})",
      "Einstellung {0} = {1} ({2})",
      "Impostazione {0} = {1} ({2})",
      "Definição {0} = {1} ({2})",
    ),
    ["raw", "raw", "raw"],
  ],
  [
    /^Root binary found: (.+?) \(binary: (.+)\)$/s,
    t(
      "Binario de root encontrado: {0} ({1})",
      "Root binary found: {0} ({1})",
      "Binaire root trouvé : {0} ({1})",
      "Root-Binärdatei gefunden: {0} ({1})",
      "Binario di root trovato: {0} ({1})",
      "Binário de root encontrado: {0} ({1})",
    ),
    ["raw", "raw"],
  ],
  [
    /^Found trusted ADB key for user '(.+?)' with fingerprint '(.+)'$/s,
    t(
      "Clave ADB de confianza para el usuario {0}, huella {1}",
      "Trusted ADB key for user {0}, fingerprint {1}",
      "Clé ADB de confiance pour l’utilisateur {0}, empreinte {1}",
      "Vertrauenswürdiger ADB-Schlüssel für Benutzer {0}, Fingerabdruck {1}",
      "Chiave ADB attendibile per l’utente {0}, impronta {1}",
      "Chave ADB de confiança para o utilizador {0}, impressão {1}",
    ),
    ["raw", "raw"],
  ],
  [
    /^Found an invalid trusted ADB host key: (.+)$/s,
    t(
      "Clave ADB de confianza no válida: {0}",
      "Invalid trusted ADB host key: {0}",
      "Clé ADB de confiance non valide : {0}",
      "Ungültiger vertrauenswürdiger ADB-Schlüssel: {0}",
      "Chiave ADB attendibile non valida: {0}",
      "Chave ADB de confiança inválida: {0}",
    ),
    ["raw"],
  ],
  [
    /^Package '(.+?)' had risky permission '(.+?)' set to '(.+?)' at (.+)$/s,
    t(
      "La app {0} tenía el permiso de riesgo {1} en «{2}» el {3}",
      "App {0} had risky permission {1} set to “{2}” at {3}",
      "L’application {0} avait l’autorisation à risque {1} sur « {2} » le {3}",
      "Die App {0} hatte die riskante Berechtigung {1} auf „{2}“ am {3}",
      "L’app {0} aveva il permesso rischioso {1} impostato su «{2}» il {3}",
      "A app {0} tinha a permissão de risco {1} definida como «{2}» em {3}",
    ),
    ["raw", "raw", "raw", "raw"],
  ],
  [
    /^Suspicious mount options found for (.+?): (.+)$/s,
    t(
      "Opciones de montaje sospechosas en {0}: {1}",
      "Suspicious mount options on {0}: {1}",
      "Options de montage suspectes sur {0} : {1}",
      "Verdächtige Mount-Optionen für {0}: {1}",
      "Opzioni di montaggio sospette su {0}: {1}",
      "Opções de montagem suspeitas em {0}: {1}",
    ),
    ["raw", "raw"],
  ],
  [
    /^installed app (\S+) is not signed by (.+?): signing certificate (.+)$/s,
    t(
      "la app instalada {0} no está firmada por {1}: certificado de firma {2}",
      "installed app {0} is not signed by {1}: signing certificate {2}",
      "l’application installée {0} n’est pas signée par {1} : certificat de signature {2}",
      "die installierte App {0} ist nicht von {1} signiert: Signaturzertifikat {2}",
      "l’app installata {0} non è firmata da {1}: certificato di firma {2}",
      "a app instalada {0} não está assinada pela {1}: certificado de assinatura {2}",
    ),
    ["raw", "raw", "raw"],
  ],
  [
    /^installed app (.+)$/s,
    t(
      "App instalada: {0}",
      "Installed app: {0}",
      "Application installée : {0}",
      "Installierte App: {0}",
      "App installata: {0}",
      "App instalada: {0}",
    ),
    ["raw"],
  ],
  [
    /^APK of ([^:]+): (.+)$/s,
    t(
      "Archivo de instalación de {0}: {1}",
      "Install file of {0}: {1}",
      "Fichier d’installation de {0} : {1}",
      "Installationsdatei von {0}: {1}",
      "File di installazione di {0}: {1}",
      "Ficheiro de instalação de {0}: {1}",
    ),
    ["raw", "raw"],
  ],
  [
    /^open network connection: (.+)$/s,
    t(
      "Conexión de red abierta: {0}",
      "Open network connection: {0}",
      "Connexion réseau ouverte : {0}",
      "Offene Netzwerkverbindung: {0}",
      "Connessione di rete aperta: {0}",
      "Ligação de rede aberta: {0}",
    ),
    ["raw"],
  ],
  [
    /^private DNS server: (.+)$/s,
    t(
      "Servidor DNS privado: {0}",
      "Private DNS server: {0}",
      "Serveur DNS privé : {0}",
      "Privater DNS-Server: {0}",
      "Server DNS privato: {0}",
      "Servidor DNS privado: {0}",
    ),
    ["raw"],
  ],
  [
    /^HTTP proxy: (.+)$/s,
    t(
      "Proxy de red: {0}",
      "Network proxy: {0}",
      "Proxy réseau : {0}",
      "Netzwerk-Proxy: {0}",
      "Proxy di rete: {0}",
      "Proxy de rede: {0}",
    ),
    ["raw"],
  ],
  [
    /^(\d+) app\(s\) not installed from a known app store: (.+)$/s,
    t(
      "{0} {0?app no instalada|apps no instaladas} desde una tienda conocida: {1}",
      "{0} {0?app|apps} not installed from a known app store: {1}",
      "{0} {0?application non installée|applications non installées} depuis une boutique connue : {1}",
      "{0} {0?App|Apps} nicht aus einem bekannten Store installiert: {1}",
      "{0} app non {0?installata|installate} da uno store noto: {1}",
      "{0} {0?app não instalada|apps não instaladas} a partir de uma loja conhecida: {1}",
    ),
    ["raw", "raw"],
  ],
  [
    /^A global HTTP proxy is configured: (.+)$/s,
    t(
      "Hay un proxy de red configurado: {0}",
      "A network proxy is set: {0}",
      "Un proxy réseau est configuré : {0}",
      "Ein Netzwerk-Proxy ist eingerichtet: {0}",
      "È configurato un proxy di rete: {0}",
      "Há um proxy de rede configurado: {0}",
    ),
    ["raw"],
  ],
];
export function evidenceText(value: string, language: Language) {
  for (const rule of EVIDENCE) {
    const match = rule[0].exec(value);
    if (match)
      return readableDates(
        translateFragments(apply(rule, match, language), language),
        language,
      );
  }
  return readableDates(translateFragments(value, language), language);
}

/** Dates in evidence as people read them, as the event date is shown: a
 *  UTC time in this computer's time zone (`2026-11-19T03:12:58Z`), and a
 *  phone's own clock as it was (`2026-11-12 03:17:45 (phone time)`). The
 *  report's data keeps the exact values. */
export function readableDates(text: string, language: Language) {
  const long = { dateStyle: "long", timeStyle: "short" } as const;
  return text
    .replace(
      /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b/g,
      (iso) => {
        const date = new Date(iso);
        return Number.isNaN(date.getTime())
          ? iso
          : date.toLocaleString(language, long);
      },
    )
    .replace(
      /\b(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})(?::\d{2})?(?= \()/g,
      (whole, y, mo, d, h, mi) => {
        const date = new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi));
        return Number.isNaN(date.getTime())
          ? whole
          : date.toLocaleString(language, { ...long, timeZone: "UTC" });
      },
    );
}

export const nativeLanguages = LANGS;
