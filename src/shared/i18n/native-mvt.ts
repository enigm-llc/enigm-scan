import type { Language } from "./i18n";

/**
 * Messages MVT writes in its alerts, in the reader's language. MVT adds
 * where its indicators came from (`from "Default collection"`); Scan gives
 * it one signed list, so that says nothing and is left out: the report names
 * the published source of each match on its own.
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

const FROM = String.raw`(?: matching indicators? (?:from|form) "[^"]*")?`;
/** `Found a known suspicious <what> "<value>" matching indicators from "…"`. */
// Fixed words from this file, never a value from a report.
const known = (what: string) =>
  // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
  new RegExp(String.raw`^Found a known suspicious ${what} "([^"]*)"${FROM}`);

export const MVT_PATTERNS: Array<[RegExp, T]> = [
  [
    /^(?:Maybe f|F)ound a (?:known suspicious (?:URL|domain)|sub-domain with a? ?suspicious top level) (\S+) shortened as (\S+) matching indicator "([^"]*)" from "[^"]*"/,
    t(
      "Dirección de spyware conocida: $1, abreviada como $2 (coincide con $3)",
      "Known spyware address: $1, shortened as $2 (matches $3)",
      "Adresse de logiciel espion connue : $1, raccourcie en $2 (correspond à $3)",
      "Bekannte Spyware-Adresse: $1, gekürzt als $2 (entspricht $3)",
      "Indirizzo di spyware noto: $1, abbreviato in $2 (corrisponde a $3)",
      "Endereço de spyware conhecido: $1, abreviado como $2 (corresponde a $3)",
    ),
  ],
  [
    /^(?:Maybe f|F)ound a (?:known suspicious (?:URL|domain)|sub-domain with a? ?suspicious top level) (\S+) matching indicator "([^"]*)" from "[^"]*"/,
    t(
      "Dirección de spyware conocida: $1 (coincide con $2)",
      "Known spyware address: $1 (matches $2)",
      "Adresse de logiciel espion connue : $1 (correspond à $2)",
      "Bekannte Spyware-Adresse: $1 (entspricht $2)",
      "Indirizzo di spyware noto: $1 (corrisponde a $2)",
      "Endereço de spyware conhecido: $1 (corresponde a $2)",
    ),
  ],
  [
    /^Found a (?:truncated )?known suspicious process name "([^"]*)" matching indicators from "[^"]*"/,
    t(
      "Proceso con un nombre de spyware conocido: $1",
      "Process with a known spyware name: $1",
      "Processus portant un nom de logiciel espion connu : $1",
      "Prozess mit einem bekannten Spyware-Namen: $1",
      "Processo con un nome di spyware noto: $1",
      "Processo com um nome de spyware conhecido: $1",
    ),
  ],
  [
    known("email address"),
    t(
      "Correo electrónico de spyware conocido: $1",
      "Known spyware email address: $1",
      "Adresse e-mail de logiciel espion connue : $1",
      "Bekannte Spyware-E-Mail-Adresse: $1",
      "Indirizzo e-mail di spyware noto: $1",
      "Endereço de e-mail de spyware conhecido: $1",
    ),
  ],
  [
    known("file name"),
    t(
      "Archivo con un nombre de spyware conocido: $1",
      "File with a known spyware name: $1",
      "Fichier portant un nom de logiciel espion connu : $1",
      "Datei mit einem bekannten Spyware-Namen: $1",
      "File con un nome di spyware noto: $1",
      "Ficheiro com um nome de spyware conhecido: $1",
    ),
  ],
  [
    known("file path"),
    t(
      "Archivo en una ruta de spyware conocida: $1",
      "File at a known spyware path: $1",
      "Fichier à un emplacement de logiciel espion connu : $1",
      "Datei an einem bekannten Spyware-Pfad: $1",
      "File in un percorso di spyware noto: $1",
      "Ficheiro num caminho de spyware conhecido: $1",
    ),
  ],
  [
    /^Found known suspicious process name mentioned in file at path "([^"]*)" matching indicators from "[^"]*"/,
    t(
      "Archivo que nombra un proceso de spyware conocido: $1",
      "File that names a known spyware process: $1",
      "Fichier qui nomme un processus de logiciel espion connu : $1",
      "Datei, die einen bekannten Spyware-Prozess nennt: $1",
      "File che nomina un processo di spyware noto: $1",
      "Ficheiro que nomeia um processo de spyware conhecido: $1",
    ),
  ],
  [
    /^Found a known (?:suspicious profile ID|malicious configuration profile) "([^"]*)"(?: with UUID "?[^" ]*"?)?(?: matching indicators? from "[^"]*")?/,
    t(
      "Perfil de configuración de spyware conocido: $1",
      "Known spyware configuration profile: $1",
      "Profil de configuration de logiciel espion connu : $1",
      "Bekanntes Spyware-Konfigurationsprofil: $1",
      "Profilo di configurazione di spyware noto: $1",
      "Perfil de configuração de spyware conhecido: $1",
    ),
  ],
  [
    known("file with hash"),
    t(
      "Archivo de spyware conocido, con huella $1",
      "Known spyware file, with fingerprint $1",
      "Fichier de logiciel espion connu, empreinte $1",
      "Bekannte Spyware-Datei mit Fingerabdruck $1",
      "File di spyware noto, con impronta $1",
      "Ficheiro de spyware conhecido, com impressão digital $1",
    ),
  ],
  [
    known("app certf?ificate with hash"),
    t(
      "App firmada con un certificado de spyware conocido: $1",
      "App signed with a known spyware certificate: $1",
      "App signée avec un certificat de logiciel espion connu : $1",
      "App mit einem bekannten Spyware-Zertifikat signiert: $1",
      "App firmata con un certificato di spyware noto: $1",
      "App assinada com um certificado de spyware conhecido: $1",
    ),
  ],
  [
    known("app with ID"),
    t(
      "App de spyware conocida: $1",
      "Known spyware app: $1",
      "App de logiciel espion connue : $1",
      "Bekannte Spyware-App: $1",
      "App di spyware nota: $1",
      "App de spyware conhecida: $1",
    ),
  ],
  [
    known("Android property"),
    t(
      "Ajuste interno que deja un spyware conocido: $1",
      "Internal setting left by known spyware: $1",
      "Réglage interne laissé par un logiciel espion connu : $1",
      "Interne Einstellung, die bekannte Spyware hinterlässt: $1",
      "Impostazione interna lasciata da uno spyware noto: $1",
      "Definição interna deixada por um spyware conhecido: $1",
    ),
  ],
  [
    /^Found mention of domain "([^"]*)" in a backup file with path: /,
    t(
      "Dirección de spyware conocida, $1, en el nombre de un archivo de la copia: ",
      "Known spyware address, $1, in the name of a file of the backup: ",
      "Adresse de logiciel espion connue, $1, dans le nom d’un fichier de la sauvegarde : ",
      "Bekannte Spyware-Adresse, $1, im Namen einer Datei des Backups: ",
      "Indirizzo di spyware noto, $1, nel nome di un file del backup: ",
      "Endereço de spyware conhecido, $1, no nome de um ficheiro da cópia: ",
    ),
  ],
  [
    /^Found mention of a known malicious process "([^"]*)" in shutdown\.log/,
    t(
      "Proceso de spyware conocido en shutdown.log: $1",
      "Known spyware process in shutdown.log: $1",
      "Processus de logiciel espion connu dans shutdown.log : $1",
      "Bekannter Spyware-Prozess in shutdown.log: $1",
      "Processo di spyware noto in shutdown.log: $1",
      "Processo de spyware conhecido em shutdown.log: $1",
    ),
  ],
  [
    /^Found a (?:known malicious domain|suspicious process name|suspicious file path) in LocationD entry (.+?)(?= — |; seen |$)/,
    t(
      "Rastro de spyware conocido en el registro de apps que usan la ubicación: $1",
      "Trace of known spyware in the record of apps that use the location: $1",
      "Trace d’un logiciel espion connu dans le registre des apps qui utilisent la position : $1",
      "Spur bekannter Spyware im Verzeichnis der Apps, die den Standort nutzen: $1",
      "Traccia di spyware noto nel registro delle app che usano la posizione: $1",
      "Rasto de spyware conhecido no registo das apps que usam a localização: $1",
    ),
  ],
  [
    /^Found an installed package related to rooting\/jailbreaking: "([^"]*)"/,
    t(
      "App instalada para hacer root: $1",
      "Installed app for rooting the phone: $1",
      "App installée pour rooter le téléphone : $1",
      "Installierte App zum Rooten des Telefons: $1",
      "App installata per eseguire il root: $1",
      "App instalada para fazer root: $1",
    ),
  ],
  [
    /^Found a non-system package installed via adb or another method: "([^"]*)"/,
    t(
      "App instalada desde un ordenador u otro medio fuera de las tiendas: $1",
      "App installed from a computer or another way outside the stores: $1",
      "App installée depuis un ordinateur ou par un autre moyen hors des boutiques : $1",
      "App von einem Computer oder auf anderem Weg außerhalb der Stores installiert: $1",
      "App installata da un computer o in altro modo fuori dagli store: $1",
      "App instalada a partir de um computador ou por outro meio fora das lojas: $1",
    ),
  ],
  [
    /^Found a package installed via a browser \(installer="([^"]*)"\): "([^"]*)"/,
    t(
      "App instalada desde un navegador ($1): $2",
      "App installed from a browser ($1): $2",
      "App installée depuis un navigateur ($1) : $2",
      "App aus einem Browser installiert ($1): $2",
      "App installata da un browser ($1): $2",
      "App instalada a partir de um navegador ($1): $2",
    ),
  ],
  [
    /^Found root binary "([^"]*)" at path "([^"]*)"/,
    t(
      "Binario de root encontrado: $2 ($1)",
      "Root binary found: $2 ($1)",
      "Binaire root trouvé : $2 ($1)",
      "Root-Binärdatei gefunden: $2 ($1)",
      "Binario di root trovato: $2 ($1)",
      "Binário de root encontrado: $2 ($1)",
    ),
  ],
  [
    /^Found suspicious "[^"]*" setting "([^"]*?) = ([^"]*)" \(/,
    t(
      "Ajuste $1 = $2 (",
      "Setting $1 = $2 (",
      "Réglage $1 = $2 (",
      "Einstellung $1 = $2 (",
      "Impostazione $1 = $2 (",
      "Definição $1 = $2 (",
    ),
  ],
  [
    /^Security package "([^"]*)" disabled on the phone/,
    t(
      "App de seguridad desactivada en el móvil: $1",
      "Security app turned off on the phone: $1",
      "App de sécurité désactivée sur le téléphone : $1",
      "Sicherheits-App auf dem Telefon deaktiviert: $1",
      "App di sicurezza disattivata sul telefono: $1",
      "App de segurança desativada no telemóvel: $1",
    ),
  ],
  [
    /^System OTA update package "([^"]*)" disabled on the phone/,
    t(
      "Actualizaciones del sistema desactivadas en el móvil: $1",
      "System updates turned off on the phone: $1",
      "Mises à jour du système désactivées sur le téléphone : $1",
      "System-Updates auf dem Telefon deaktiviert: $1",
      "Aggiornamenti di sistema disattivati sul telefono: $1",
      "Atualizações do sistema desativadas no telemóvel: $1",
    ),
  ],
  [
    /^Risky package '([^']*)' had '([^']*)' permission set to '([^']*)' at /,
    t(
      "La app $1 tenía el permiso $2 en «$3» el ",
      "The app $1 had the permission $2 set to “$3” on ",
      "L’app $1 avait l’autorisation $2 réglée sur « $3 » le ",
      "Die App $1 hatte die Berechtigung $2 auf „$3“ am ",
      "L’app $1 aveva il permesso $2 impostato su «$3» il ",
      "A app $1 tinha a permissão $2 em «$3» a ",
    ),
  ],
  [
    /^Missing process (\d+)\. Previous process at "([^"]*)" \(([^)]*)\)/,
    t(
      "Falta un programa en el registro de uso de la red (número $1); el anterior es $3, el $2",
      "A program is missing from the record of network use (number $1); the one before it is $3, on $2",
      "Un programme manque dans le registre d’utilisation du réseau (numéro $1) ; le précédent est $3, le $2",
      "Im Verzeichnis der Netznutzung fehlt ein Programm (Nummer $1); das vorherige ist $3, am $2",
      "Manca un programma nel registro d’uso della rete (numero $1); il precedente è $3, il $2",
      "Falta um programa no registo de uso da rede (número $1); o anterior é $3, a $2",
    ),
  ],
  [
    /^Found manipulated process entry (\d+)(?:\. Entry on |\/)/,
    t(
      "Registro de uso de la red borrado en parte: el programa número $1 ya no está ",
      "Record of network use partly deleted: program number $1 is no longer there ",
      "Registre d’utilisation du réseau effacé en partie : le programme numéro $1 n’y est plus ",
      "Verzeichnis der Netznutzung teilweise gelöscht: Programm Nummer $1 fehlt ",
      "Registro d’uso della rete cancellato in parte: il programma numero $1 non c’è più ",
      "Registo de uso da rede apagado em parte: o programa número $1 já não está lá ",
    ),
  ],
  [
    /^Could not find the binary associated with the process with name (.+?)(?: \(However, the process name might have been truncated in the database\))?(?= — |; seen |$)/,
    t(
      "Un programa usó la red y no hay ningún archivo con su nombre: $1",
      "A program used the network and no file has its name: $1",
      "Un programme a utilisé le réseau et aucun fichier ne porte son nom : $1",
      "Ein Programm nutzte das Netz, und keine Datei trägt seinen Namen: $1",
      "Un programma ha usato la rete e nessun file ha il suo nome: $1",
      "Um programa usou a rede e nenhum ficheiro tem o seu nome: $1",
    ),
  ],
  [
    /^Found process entry with empty 'proc_name': (\S+) at /,
    t(
      "Un programa sin nombre usó la red (número $1) el ",
      "A program without a name used the network (number $1) on ",
      "Un programme sans nom a utilisé le réseau (numéro $1) le ",
      "Ein Programm ohne Namen nutzte das Netz (Nummer $1) am ",
      "Un programma senza nome ha usato la rete (numero $1) il ",
      "Um programa sem nome usou a rede (número $1) a ",
    ),
  ],
  [
    /^Found (?:an invalid|a) trusted ADB host key(?:, but the AndroidQF acquisition does not include its host key| different from the AndroidQF acquisition host| last connected at least one day before the AndroidQF acquisition)?: /,
    t(
      "Un ordenador tiene permiso para la depuración USB de este móvil: ",
      "A computer is allowed to use this phone’s USB debugging: ",
      "Un ordinateur est autorisé à utiliser le débogage USB de ce téléphone : ",
      "Ein Computer darf das USB-Debugging dieses Telefons nutzen: ",
      "Un computer è autorizzato al debug USB di questo telefono: ",
      "Um computador tem permissão para a depuração USB deste telemóvel: ",
    ),
  ],
];
