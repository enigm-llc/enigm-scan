import type { Language } from "./i18n";

/**
 * What a check could not read, said at the end of its detail, and the checks
 * and evidence of the bug report, the app hashes and the iPhone's diagnostic
 * reports. Kept apart from native-extra.ts, which they extend.
 */
type T = Record<Language, string>;
const t = (
  es: string,
  en: string,
  fr: string,
  de: string,
  it: string,
  pt: string,
): T => ({ es, en, fr, de, it, pt });

const PARTS: Record<string, T> = {
  "links in messages": t(
    "los enlaces de los mensajes",
    "the links in messages",
    "les liens des messages",
    "die Links in Nachrichten",
    "i link nei messaggi",
    "as ligações das mensagens",
  ),
  "Safari history": t(
    "el historial de Safari",
    "Safari’s history",
    "l’historique de Safari",
    "der Safari-Verlauf",
    "la cronologia di Safari",
    "o histórico do Safari",
  ),
  "Chrome history": t(
    "el historial de Chrome",
    "Chrome’s history",
    "l’historique de Chrome",
    "der Chrome-Verlauf",
    "la cronologia di Chrome",
    "o histórico do Chrome",
  ),
  "Firefox history": t(
    "el historial de Firefox",
    "Firefox’s history",
    "l’historique de Firefox",
    "der Firefox-Verlauf",
    "la cronologia di Firefox",
    "o histórico do Firefox",
  ),
  "configuration profiles": t(
    "los perfiles de configuración",
    "the configuration profiles",
    "les profils de configuration",
    "die Konfigurationsprofile",
    "i profili di configurazione",
    "os perfis de configuração",
  ),
  "the network use of programs": t(
    "el uso de la red de los programas",
    "the network use of programs",
    "l’utilisation du réseau par les programmes",
    "die Netznutzung der Programme",
    "l’uso della rete dei programmi",
    "o uso da rede pelos programas",
  ),
  "the backup's list of files": t(
    "la lista de archivos de la copia",
    "the backup’s list of files",
    "la liste des fichiers de la sauvegarde",
    "die Dateiliste des Backups",
    "l’elenco dei file del backup",
    "a lista de ficheiros da cópia",
  ),
  "the attachments of messages": t(
    "los adjuntos de los mensajes",
    "the attachments of messages",
    "les pièces jointes des messages",
    "die Anhänge der Nachrichten",
    "gli allegati dei messaggi",
    "os anexos das mensagens",
  ),
  "code signatures": t(
    "las firmas del código",
    "the code signatures",
    "les signatures du code",
    "die Codesignaturen",
    "le firme del codice",
    "as assinaturas do código",
  ),
  "which process started each one": t(
    "qué proceso inició cada uno",
    "which process started each one",
    "quel processus a lancé chacun",
    "welcher Prozess jeden gestartet hat",
    "quale processo ha avviato ciascuno",
    "que processo iniciou cada um",
  ),
  "the code they were running": t(
    "el código que ejecutaban",
    "the code they were running",
    "le code qu’ils exécutaient",
    "den Code, den sie ausführten",
    "il codice che eseguivano",
    "o código que executavam",
  ),
};
const GAP = / (Could not be read|This sysdiagnose did not say): ([^.]+)\.$/;
const LEADS: Record<string, T> = {
  "Could not be read": t(
    "No se pudo leer: ",
    "Could not be read: ",
    "N’a pas pu être lu : ",
    "Nicht gelesen werden konnte: ",
    "Non è stato possibile leggere: ",
    "Não foi possível ler: ",
  ),
  "This sysdiagnose did not say": t(
    "Este sysdiagnose no decía: ",
    "This sysdiagnose did not say: ",
    "Ce sysdiagnose n’indiquait pas : ",
    "Diese Sysdiagnose enthielt nicht: ",
    "Questo sysdiagnose non diceva: ",
    "Este sysdiagnose não dizia: ",
  ),
};

const MORE = / (\d+) more could not be copied or read\.$/;
const MORE_LOST = t(
  " Otros {0} no se pudieron copiar o leer.",
  " {0} more could not be copied or read.",
  " {0} autres n’ont pas pu être copiés ou lus.",
  " {0} weitere konnten nicht kopiert oder gelesen werden.",
  " Altri {0} non sono stati copiati o letti.",
  " Outros {0} não foram copiados ou lidos.",
);
const ONE_LOST = t(
  " Otro no se pudo copiar o leer.",
  " One more could not be copied or read.",
  " Un autre n’a pas pu être copié ou lu.",
  " Ein weiterer konnte nicht kopiert oder gelesen werden.",
  " Un altro non è stato copiato o letto.",
  " Outro não foi copiado ou lido.",
);

/** A detail without its last sentence on what could not be read, and that
 *  sentence in the reader's language. */
export function splitGap(detail: string, language: Language) {
  const more = MORE.exec(detail);
  if (more) {
    const lost = Number(more[1]);
    return {
      detail: detail.slice(0, more.index),
      gap: (lost === 1 ? ONE_LOST : MORE_LOST)[language].replace(
        "{0}",
        lost.toLocaleString(language),
      ),
    };
  }
  const match = GAP.exec(detail);
  if (!match) return { detail, gap: "" };
  const parts = match[2]
    .split(", ")
    .map((part) => PARTS[part]?.[language] ?? part);
  return {
    detail: detail.slice(0, match.index),
    gap: ` ${LEADS[match[1]][language]}${parts.join(", ")}.`,
  };
}

export const GAP_NAMES: Record<string, T> = {
  android_bugreport_addresses: t(
    "Direcciones en el informe del móvil",
    "Addresses in the phone’s report",
    "Adresses dans le rapport du téléphone",
    "Adressen im Bericht des Telefons",
    "Indirizzi nel rapporto del telefono",
    "Endereços no relatório do telemóvel",
  ),
  android_app_hashes: t(
    "Archivos de las apps",
    "App files",
    "Fichiers des apps",
    "App-Dateien",
    "File delle app",
    "Ficheiros das apps",
  ),
  mvt_alerts_unread: t(
    "Resultados de MVT",
    "MVT results",
    "Résultats de MVT",
    "Ergebnisse von MVT",
    "Risultati di MVT",
    "Resultados do MVT",
  ),
};

/** Details made of independent sentences, each there or not: every one is
 *  translated by itself, in this order. */
export const GAP_SENTENCES: Record<string, Array<[RegExp, T]>> = {
  mvt_artifact_analysis: [
    [
      /MVT modules that read data of this phone and compared it with known indicators: (\d+); with nothing to read or compare: (\d+); failed: (\d+)\./,
      t(
        "Módulos de MVT que leyeron datos de este móvil y los compararon con indicadores conocidos: {0}. Sin nada que leer o comparar: {1}. Fallidos: {2}.",
        "MVT modules that read data of this phone and compared it with known indicators: {0}. With nothing to read or compare: {1}. Failed: {2}.",
        "Modules de MVT ayant lu des données de ce téléphone et les ayant comparées à des indicateurs connus : {0}. Sans rien à lire ou à comparer : {1}. En échec : {2}.",
        "MVT-Module, die Daten dieses Telefons gelesen und mit bekannten Indikatoren verglichen haben: {0}. Ohne etwas zum Lesen oder Vergleichen: {1}. Fehlgeschlagen: {2}.",
        "Moduli di MVT che hanno letto dati di questo telefono e li hanno confrontati con indicatori noti: {0}. Senza nulla da leggere o confrontare: {1}. Falliti: {2}.",
        "Módulos do MVT que leram dados deste telemóvel e os compararam com indicadores conhecidos: {0}. Sem nada para ler ou comparar: {1}. Falhados: {2}.",
      ),
    ],
    [
      /Too little was read to say that nothing was found\./,
      t(
        "Se leyó demasiado poco para poder decir que no se encontró nada.",
        "Too little was read to say that nothing was found.",
        "Trop peu de données ont été lues pour pouvoir dire que rien n’a été trouvé.",
        "Es wurde zu wenig gelesen, um sagen zu können, dass nichts gefunden wurde.",
        "È stato letto troppo poco per poter dire che non è stato trovato nulla.",
        "Foi lido muito pouco para se poder dizer que nada foi encontrado.",
      ),
    ],
  ],
  android_bugreport_addresses: [
    [
      /^(\d+) text files of the bug report compared with known spyware domains and addresses\./,
      t(
        "{0} {0?archivo de texto del informe del móvil comparado|archivos de texto del informe del móvil comparados} con los dominios y direcciones de spyware conocidos.",
        "{0} text {0?file|files} of the phone’s report compared with known spyware domains and addresses.",
        "{0} {0?fichier texte du rapport du téléphone comparé|fichiers texte du rapport du téléphone comparés} aux domaines et adresses de logiciels espions connus.",
        "{0} {0?Textdatei|Textdateien} des Telefonberichts mit bekannten Spyware-Domains und -Adressen verglichen.",
        "{0} file di testo del rapporto del telefono {0?confrontato|confrontati} con i domini e gli indirizzi di spyware noti.",
        "{0} {0?ficheiro de texto do relatório do telemóvel comparado|ficheiros de texto do relatório do telemóvel comparados} com os domínios e endereços de spyware conhecidos.",
      ),
    ],
    [
      /(?:^| )(\d+) files could not be read to the end\./,
      t(
        "{0} {0?archivo|archivos} no se {0?pudo|pudieron} leer hasta el final.",
        "{0} {0?file|files} could not be read to the end.",
        "{0} {0?fichier n’a|fichiers n’ont} pas pu être {0?lu|lus} jusqu’au bout.",
        "{0} {0?Datei konnte|Dateien konnten} nicht bis zum Ende gelesen werden.",
        "{0} file non {0?è stato letto|sono stati letti} fino alla fine.",
        "{0} {0?ficheiro não foi lido|ficheiros não foram lidos} até ao fim.",
      ),
    ],
    [
      /The report's list of files is damaged or cut short: any file after that point was not read\./,
      t(
        "La lista de archivos del informe está dañada o cortada: los archivos a partir de ese punto no se leyeron.",
        "The report’s list of files is damaged or cut short: any file after that point was not read.",
        "La liste des fichiers du rapport est endommagée ou tronquée : les fichiers situés après ce point n’ont pas été lus.",
        "Die Dateiliste des Berichts ist beschädigt oder abgeschnitten: Dateien nach dieser Stelle wurden nicht gelesen.",
        "L’elenco dei file del rapporto è danneggiato o troncato: i file dopo quel punto non sono stati letti.",
        "A lista de ficheiros do relatório está danificada ou cortada: os ficheiros a partir desse ponto não foram lidos.",
      ),
    ],
    [
      /There were too many matches: only part of them is included\./,
      t(
        "Hubo demasiadas coincidencias: solo se incluye una parte.",
        "There were too many matches: only part of them is included.",
        "Il y a eu trop de correspondances : seule une partie est incluse.",
        "Es gab zu viele Treffer: Nur ein Teil davon ist enthalten.",
        "Ci sono state troppe corrispondenze: ne è inclusa solo una parte.",
        "Houve demasiadas correspondências: só está incluída uma parte.",
      ),
    ],
    [
      /^The bug report could not be opened/,
      t(
        "No se pudo abrir el informe del móvil para buscar direcciones de spyware conocidas.",
        "The phone’s report could not be opened to look for known spyware addresses.",
        "Le rapport du téléphone n’a pas pu être ouvert pour y chercher des adresses de logiciels espions connues.",
        "Der Bericht des Telefons konnte nicht geöffnet werden, um nach bekannten Spyware-Adressen zu suchen.",
        "Non è stato possibile aprire il rapporto del telefono per cercare indirizzi di spyware noti.",
        "Não foi possível abrir o relatório do telemóvel para procurar endereços de spyware conhecidos.",
      ),
    ],
  ],
};

export const GAP_DETAILS: Record<string, Array<[RegExp, T]>> = {
  android_app_hashes: [
    [
      /^(\d+) of (\d+) APK files could not be read/,
      t(
        "{0} de {1} archivos de apps no se {0?pudo|pudieron} leer, así que no se {0?comparó|compararon} con las huellas de malware y stalkerware conocidos.",
        "{0} of {1} app files could not be read, so {0?it was|they were} not compared with the fingerprints of known malware and stalkerware.",
        "{0} fichiers d’apps sur {1} n’ont pas pu être lus et n’ont donc pas été comparés aux empreintes de logiciels malveillants et stalkerwares connus.",
        "{0} von {1} App-Dateien konnten nicht gelesen und daher nicht mit den Fingerabdrücken bekannter Malware und Stalkerware verglichen werden.",
        "Non è stato possibile leggere {0} file di app su {1}, che quindi non sono stati confrontati con le impronte di malware e stalkerware noti.",
        "Não foi possível ler {0} de {1} ficheiros de apps, que por isso não foram comparados com as impressões digitais de malware e stalkerware conhecidos.",
      ),
    ],
  ],
  android_hidden_apps: [
    [
      /^The list of installed apps or the system's own records could not be read/,
      t(
        "No se pudo leer la lista de apps instaladas o los registros del sistema, así que no se buscaron apps escondidas.",
        "The list of installed apps or the system’s own records could not be read, so hidden apps were not looked for.",
        "La liste des applications installées ou les registres du système n’ont pas pu être lus ; les applications cachées n’ont donc pas été recherchées.",
        "Die Liste installierter Apps oder die Aufzeichnungen des Systems konnten nicht gelesen werden, daher wurde nicht nach versteckten Apps gesucht.",
        "Non è stato possibile leggere l’elenco delle app installate o i registri di sistema, quindi non sono state cercate app nascoste.",
        "Não foi possível ler a lista de apps instaladas ou os registos do sistema, por isso não se procuraram apps escondidas.",
      ),
    ],
  ],
  mvt_alerts_unread: [
    [
      /^The results of (\d+) MVT module\(s\) could not be read: (.+)\.$/,
      t(
        "No se pudieron leer los resultados de {0} {0?módulo|módulos} de MVT: {1}.",
        "The results of {0} MVT {0?module|modules} could not be read: {1}.",
        "Les résultats de {0} {0?module|modules} de MVT n’ont pas pu être lus : {1}.",
        "Die Ergebnisse von {0} MVT-{0?Modul|Modulen} konnten nicht gelesen werden: {1}.",
        "Non è stato possibile leggere i risultati di {0} {0?modulo|moduli} di MVT: {1}.",
        "Não foi possível ler os resultados de {0} {0?módulo|módulos} do MVT: {1}.",
      ),
    ],
  ],
  ios_crash_reports: [
    [
      /^The copy of the crash reports was cut short: the (\d+) already copied were checked/,
      t(
        "La copia de los informes de fallos se cortó: se {0?revisó el que ya se había|revisaron los {0} que ya se habían} copiado; el resto no se pudo leer por USB.",
        "The copy of the crash reports was cut short: the {0?one|{0}} already copied {0?was|were} checked; the rest could not be read over USB.",
        "La copie des rapports de plantage a été interrompue : {0?celui déjà copié a été vérifié|les {0} déjà copiés ont été vérifiés} ; le reste n’a pas pu être lu par USB.",
        "Die Kopie der Absturzberichte brach ab: {0?Der bereits kopierte wurde|Die {0} bereits kopierten wurden} geprüft; der Rest konnte nicht über USB gelesen werden.",
        "La copia dei rapporti di arresto si è interrotta: {0?quello già copiato è stato controllato|i {0} già copiati sono stati controllati}; non è stato possibile leggere il resto via USB.",
        "A cópia dos relatórios de falhas foi interrompida: {0?o que já estava copiado foi verificado|os {0} já copiados foram verificados}; não foi possível ler os restantes por USB.",
      ),
    ],
  ],
  ios_security_update: [
    [
      /^iOS (\S+) is installed, newer than every release in Apple's list when it was checked \((\S+)\)\.$/,
      t(
        "Está instalado iOS {0}, más nuevo que todas las versiones de la lista de Apple cuando se consultó ({1}).",
        "iOS {0} is installed, newer than every release in Apple’s list when it was checked ({1}).",
        "iOS {0} est installé, plus récent que toutes les versions de la liste d’Apple lors de sa consultation ({1}).",
        "iOS {0} ist installiert, neuer als alle Versionen in Apples Liste zum Zeitpunkt der Prüfung ({1}).",
        "È installato iOS {0}, più recente di tutte le versioni nell’elenco di Apple quando è stato consultato ({1}).",
        "Está instalado o iOS {0}, mais recente do que todas as versões da lista da Apple quando foi consultada ({1}).",
      ),
    ],
  ],
};

/** Where an indicator was seen, at the start of the evidence. */
export const GAP_PATTERNS: Array<[RegExp, T]> = [
  [
    /^bug report: /,
    t(
      "informe del móvil: ",
      "phone’s report: ",
      "rapport du téléphone : ",
      "Bericht des Telefons: ",
      "rapporto del telefono: ",
      "relatório do telemóvel: ",
    ),
  ],
  [
    /^shutdown\.log, process delaying a reboot on (\S+): /,
    t(
      "shutdown.log, proceso que retrasó un reinicio el $1: ",
      "shutdown.log, process that delayed a restart on $1: ",
      "shutdown.log, processus ayant retardé un redémarrage le $1 : ",
      "shutdown.log, Prozess, der einen Neustart am $1 verzögerte: ",
      "shutdown.log, processo che ha ritardato un riavvio il $1: ",
      "shutdown.log, processo que atrasou um reinício a $1: ",
    ),
  ],
  [
    /^shutdown\.log, process delaying a reboot: /,
    t(
      "shutdown.log, proceso que retrasó un reinicio: ",
      "shutdown.log, process that delayed a restart: ",
      "shutdown.log, processus ayant retardé un redémarrage : ",
      "shutdown.log, Prozess, der einen Neustart verzögerte: ",
      "shutdown.log, processo che ha ritardato un riavvio: ",
      "shutdown.log, processo que atrasou um reinício: ",
    ),
  ],
  [
    /^process running when the sysdiagnose was created on (\S+): /,
    t(
      "proceso en ejecución al crear el sysdiagnose, el $1: ",
      "process running when the sysdiagnose was created, on $1: ",
      "processus en cours lors de la création du sysdiagnose, le $1 : ",
      "Prozess, der beim Erstellen der Sysdiagnose am $1 lief: ",
      "processo in esecuzione alla creazione del sysdiagnose, il $1: ",
      "processo em execução ao criar o sysdiagnose, a $1: ",
    ),
  ],
  [
    /^process running when the sysdiagnose was created: /,
    t(
      "proceso en ejecución al crear el sysdiagnose: ",
      "process running when the sysdiagnose was created: ",
      "processus en cours lors de la création du sysdiagnose : ",
      "Prozess, der beim Erstellen der Sysdiagnose lief: ",
      "processo in esecuzione alla creazione del sysdiagnose: ",
      "processo em execução ao criar o sysdiagnose: ",
    ),
  ],
  [
    /^crash report (\S+): /,
    t(
      "informe de fallo $1: ",
      "crash report $1: ",
      "rapport de plantage $1 : ",
      "Absturzbericht $1: ",
      "rapporto di arresto $1: ",
      "relatório de falha $1: ",
    ),
  ],
  [
    /^diagnostic report (\S+): /,
    t(
      "informe de diagnóstico $1: ",
      "diagnostic report $1: ",
      "rapport de diagnostic $1 : ",
      "Diagnosebericht $1: ",
      "rapporto di diagnostica $1: ",
      "relatório de diagnóstico $1: ",
    ),
  ],
  [
    /named in (\d+) report\(s\) of iOS on heavy use of the phone/,
    t(
      "aparece en {1?un informe|$1 informes} de iOS por usar mucho el móvil",
      "named in {1?one report|$1 reports} of iOS on heavy use of the phone",
      "cité dans {1?un rapport|$1 rapports} d’iOS sur une forte utilisation du téléphone",
      "genannt in {1?einem Bericht|$1 Berichten} von iOS über starke Nutzung des Telefons",
      "citato in {1?un rapporto|$1 rapporti} di iOS sull’uso intenso del telefono",
      "referido em {1?um relatório|$1 relatórios} do iOS por usar muito o telemóvel",
    ),
  ],
  [
    /an app that did not come from an app store either/,
    t(
      "una app que tampoco viene de una tienda",
      "an app that did not come from an app store either",
      "une app qui ne vient pas non plus d’une boutique",
      "eine App, die ebenfalls nicht aus einem Store stammt",
      "un’app che non viene nemmeno da uno store",
      "uma app que também não vem de uma loja",
    ),
  ],
];
