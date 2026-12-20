import type { Language } from "./i18n";
const en = {
  backupError:
    "The backup could not be fully decrypted: check its password and try again.",
  encryptedBackup: "Encrypted iOS backup",
  backupPassword: "Backup password",
  passwordHelp:
    "Used locally for this analysis. It is not saved. Decrypted files are removed with the session.",
  decrypting: "Opening the encrypted backup",
  title: "Analyze locally",
  evidence: "Choose evidence folder",
  run: "Analyze selected data",
  cancel: "Cancel",
  progress: "Analysis progress",
  pauseMotion: "Pause animations",
  resumeMotion: "Resume animations",
  pauseLabel: "Pause",
  resumeLabel: "Resume",
  acquiring: "Copying to your computer",
  analyzing: "Looking for spyware",
  forensics: "Taking a closer look",
  finalizing: "Preparing your report",
  network: "Checking connections",
  capturing: "Watching connections",
  localProcessing: "Everything happens on your computer",
  completed: "Analysis complete",
  failed: "Analysis could not complete",
  consent: "This phone is mine, or its owner has given me permission",
  device: "Device",
  usb: "Connected phone",
  deviceLocked: "The iPhone was locked: unlock it and press “Try again”.",
  awaiting_trust: "Tap “Trust” on your iPhone",
  awaiting_passcode: "Enter the passcode on your iPhone",
  trustNow: "Unlock it and accept. We’ll start right away.",
  passcodeNow: "It authorizes the copy. We continue as soon as you enter it.",
  deviceDisconnected:
    "The iPhone was disconnected, restarted or is updating: wait, then start again.",
  androidDisconnected:
    "The Android was disconnected: plug it back in, unlock it and start again.",
  deviceNotTrusted: "The iPhone did not answer “Trust”.",
  deviceCancelled:
    "The copy was cancelled on the iPhone. Press “Try again” whenever you like.",
  elapsed: "Elapsed {t}",
  lessThanMinute: "less than a minute",
  actCapture:
    "Watching the iPhone’s connections to compare them with known spyware servers · {t} left.",
  deepTitle: "Deep check",
  deepHold: "Don't hold them: that calls emergency services.",
  usbSlow:
    "Slow connection (USB 2.0): the copy may take over an hour. A USB 3 cable speeds it up.",
  actCopy:
    "Copying messages, settings and apps to a temporary folder on this computer. Keep the phone connected and unlocked meanwhile.",
  actDecrypt:
    "Decrypting the copy with your password, only on this computer. The password is not stored anywhere.",
  actIndicators:
    "Checking every file against {n} signed indicators of known spyware and stalkerware, from public sources and Enigm.",
  actCleanup:
    "Deleting the temporary files of the copy. This computer keeps only the report, if you choose to save it.",
  statDiscarded: "media files skipped",
  unlock: "Unlock it and accept the prompt on the phone.",
  error: "We couldn’t finish the scan. Please try again.",
  nativeReport: "Analyzed on your computer",
  finishError:
    "The session could not be closed. Your report remains available. Wait for the operation to finish and retry.",
  failNotAuthorized:
    "The phone was not available: check it is still connected and unlocked, then search again.",
  failAdbExpired:
    "The USB connection to the phone closed. Search for it again to start over.",
  failCopy:
    "The phone could not be copied: keep it connected and unlocked, without updating it, and start again.",
  failBusy: "A scan is already running: wait for it to finish or cancel it.",
  failAppleUsb:
    "Apple’s USB service is missing: install Apple Devices (Windows) or usbmuxd (Linux).",
  failIphoneMissing:
    "We could not find the iPhone: check it is connected and unlocked (on Windows, with Apple Devices).",
  failAdbStart: "The Android USB tool took too long to start. Try again.",
  failIosStart:
    "The iPhone component took too long to start (perhaps an antivirus). Try again.",
  passcode_retry: "Enter the passcode again",
  passcodeRetryNow:
    "The iPhone closed the passcode request unanswered, so the copy starts again. Unlock it and enter the passcode when asked.",
  waitLeft: "Waiting time left: {t}",
  deviceTrustDenied: "“Trust” was declined on the iPhone.",
  devicePasscodeTimeout:
    "The iPhone got no passcode in time: press “Try again” and enter it when asked.",
  androidAllow: "Accept “Allow USB debugging” on the phone.",
  androidAllowTimeout: "USB debugging was not allowed on the phone.",
  enginesMissing:
    "Parts of Enigm Scan are missing (perhaps an antivirus): download it again at scan.enigm.io.",
  noEngines:
    "USB or forensic engines are unavailable in this build. Local file checks remain available, with reduced coverage.",
  files: "Existing local evidence",
  ready: "Ready",
  capError:
    "Rules are missing, expired or invalid: load a valid signed update before scanning.",
  stepConnect: "Connect",
  stepCopy: "Local copy",
  stepExtract: "Extract",
  stepAnalyze: "Analyze",
  stepReport: "Report",
  phoneTrustTitle: "Trust This Computer?",
  phoneTrustNo: "Don’t Trust",
  phoneTrustYes: "Trust",
  phonePasscode: "Enter Passcode",
  phoneKeep: "Keep it connected",
  noteCodeMaybe: "if asked, type it on your iPhone",
};
export type AgentCopy = typeof en;
const es: AgentCopy = {
  backupError:
    "No se pudo descifrar toda la copia: revisa la contraseña y vuelve a intentarlo.",
  encryptedBackup: "Copia iOS cifrada",
  backupPassword: "Contraseña de la copia",
  passwordHelp:
    "Se usa localmente para este análisis y no se guarda. Los archivos descifrados se eliminan con la sesión.",
  decrypting: "Abriendo la copia cifrada",
  title: "Analizar localmente",
  evidence: "Elegir carpeta de evidencias",
  run: "Analizar datos seleccionados",
  cancel: "Cancelar",
  progress: "Progreso del análisis",
  pauseMotion: "Pausar animaciones",
  resumeMotion: "Reanudar animaciones",
  pauseLabel: "Pausar",
  resumeLabel: "Reanudar",
  acquiring: "Copiando a tu ordenador",
  analyzing: "Buscando spyware",
  forensics: "Revisando a fondo",
  finalizing: "Preparando tu informe",
  network: "Revisando conexiones",
  capturing: "Observando conexiones",
  localProcessing: "Todo ocurre en tu ordenador",
  completed: "Análisis completado",
  failed: "No se ha podido completar el análisis",
  consent: "Este móvil es mío o tengo permiso de su dueño",
  device: "Dispositivo",
  usb: "Teléfono conectado",
  deviceLocked:
    "El iPhone estaba bloqueado: desbloquéalo y pulsa «Reintentar».",
  awaiting_trust: "Pulsa «Confiar» en tu iPhone",
  awaiting_passcode: "Introduce el código en tu iPhone",
  trustNow: "Desbloquéalo y acepta. Empezamos al instante.",
  passcodeNow: "Sirve para autorizar la copia. Seguimos en cuanto lo escribas.",
  deviceDisconnected:
    "El iPhone se desconectó, se reinició o se está actualizando: espera y vuelve a empezar.",
  androidDisconnected:
    "El Android se desconectó: vuelve a conectarlo, desbloquéalo y empieza de nuevo.",
  deviceNotTrusted: "El iPhone no respondió a «Confiar».",
  deviceCancelled:
    "La copia se canceló en el iPhone. Pulsa «Reintentar» cuando quieras.",
  elapsed: "Llevamos {t}",
  lessThanMinute: "menos de un minuto",
  actCapture:
    "Observamos las conexiones del iPhone para compararlas con servidores de spyware conocidos · tiempo restante: {t}.",
  deepTitle: "Análisis profundo",
  deepHold: "No los mantengas: llamarías a emergencias.",
  usbSlow:
    "Conexión lenta (USB 2.0): la copia puede tardar más de una hora. Un cable USB 3 la acelera.",
  actCopy:
    "Copiamos mensajes, ajustes y apps a una carpeta temporal de este ordenador. Deja el móvil conectado y desbloqueado mientras tanto.",
  actDecrypt:
    "Desciframos la copia con tu contraseña, solo en este ordenador. La contraseña no se guarda en ningún sitio.",
  actIndicators:
    "Comparamos cada archivo con {n} indicadores firmados de spyware y stalkerware conocidos, de fuentes públicas y de Enigm.",
  actCleanup:
    "Borramos los archivos temporales de la copia. Este ordenador solo conservará el informe si decides guardarlo.",
  statDiscarded: "fotos y vídeos omitidos",
  unlock: "Desbloquéalo y acepta el aviso del móvil.",
  error: "No hemos podido terminar el análisis. Vuelve a intentarlo.",
  nativeReport: "Analizado en tu ordenador",
  finishError:
    "No se ha podido cerrar la sesión. El informe sigue disponible. Espera a que termine la operación y vuelve a intentarlo.",
  failNotAuthorized:
    "El móvil no estaba disponible: comprueba que sigue conectado y desbloqueado, y búscalo.",
  failAdbExpired:
    "La conexión USB con el móvil se cerró. Vuelve a buscarlo para empezar de nuevo.",
  failCopy:
    "No se pudo copiar el móvil: déjalo conectado y desbloqueado, sin actualizarlo, y vuelve a empezar.",
  failBusy: "Ya hay un análisis en marcha: espera a que termine o cancélalo.",
  failAppleUsb:
    "Falta el servicio USB de Apple: instala Apple Devices (Windows) o usbmuxd (Linux).",
  failIphoneMissing:
    "No encontramos el iPhone: conéctalo y desbloquéalo (en Windows, con Apple Devices).",
  failAdbStart:
    "La herramienta USB de Android tardó demasiado en arrancar. Inténtalo de nuevo.",
  failIosStart:
    "El componente de iPhone tardó demasiado en arrancar (quizá por el antivirus). Inténtalo de nuevo.",
  passcode_retry: "Vuelve a escribir el código",
  passcodeRetryNow:
    "El iPhone cerró la petición del código sin respuesta, así que la copia vuelve a empezar. Desbloquéalo y escribe el código cuando te lo pida.",
  waitLeft: "Tiempo de espera restante: {t}",
  deviceTrustDenied: "Se rechazó «Confiar» en el iPhone.",
  devicePasscodeTimeout:
    "El iPhone no recibió el código a tiempo: pulsa «Reintentar» y escríbelo cuando lo pida.",
  androidAllow: "Acepta «Permitir depuración USB» en el teléfono.",
  androidAllowTimeout: "No se permitió la depuración USB en el móvil.",
  enginesMissing:
    "Faltan partes de Enigm Scan (quizá por un antivirus): descárgalo de nuevo en scan.enigm.io.",
  noEngines:
    "Los motores USB o forenses no están disponibles en esta compilación. Puedes analizar archivos locales con cobertura reducida.",
  files: "Evidencias locales existentes",
  ready: "Preparado",
  capError:
    "Las reglas faltan, han caducado o no son válidas: carga una actualización firmada válida.",
  stepConnect: "Conectar",
  stepCopy: "Copia local",
  stepExtract: "Extraer",
  stepAnalyze: "Analizar",
  stepReport: "Informe",
  phoneTrustTitle: "¿Confiar en este ordenador?",
  phoneTrustNo: "No confiar",
  phoneTrustYes: "Confiar",
  phonePasscode: "Introduce el código",
  phoneKeep: "Déjalo conectado",
  noteCodeMaybe: "si te lo pide, escríbelo en tu iPhone",
};
const fr: AgentCopy = {
  backupError:
    "La sauvegarde n’a pas pu être déchiffrée : vérifiez le mot de passe et réessayez.",
  encryptedBackup: "Sauvegarde iOS chiffrée",
  backupPassword: "Mot de passe de la sauvegarde",
  passwordHelp:
    "Utilisé localement pour cette analyse, sans enregistrement. Les fichiers déchiffrés sont supprimés avec la session.",
  decrypting: "Ouverture de la sauvegarde chiffrée",
  title: "Analyser localement",
  evidence: "Choisir le dossier de preuves",
  run: "Analyser les données sélectionnées",
  cancel: "Annuler",
  progress: "Progression de l’analyse",
  pauseMotion: "Mettre les animations en pause",
  resumeMotion: "Reprendre les animations",
  pauseLabel: "Pause",
  resumeLabel: "Reprendre",
  acquiring: "Copie vers votre ordinateur",
  analyzing: "Recherche de logiciels espions",
  forensics: "Examen approfondi",
  finalizing: "Préparation de votre rapport",
  network: "Vérification des connexions",
  capturing: "Observation des connexions",
  localProcessing: "Tout se passe sur votre ordinateur",
  completed: "Analyse terminée",
  failed: "L’analyse n’a pas abouti",
  consent: "Ce téléphone est à moi ou son propriétaire m’y autorise",
  device: "Appareil",
  usb: "Téléphone connecté",
  deviceLocked:
    "L’iPhone était verrouillé : déverrouillez-le et appuyez sur « Réessayer ».",
  awaiting_trust: "Touchez « Se fier » sur votre iPhone",
  awaiting_passcode: "Saisissez le code sur votre iPhone",
  trustNow: "Déverrouillez-le et acceptez. Nous commençons aussitôt.",
  passcodeNow:
    "Il autorise la copie. Nous continuons dès que vous l’avez saisi.",
  deviceDisconnected:
    "L’iPhone s’est déconnecté, a redémarré ou se met à jour : patientez, puis recommencez.",
  androidDisconnected:
    "L’Android s’est déconnecté : rebranchez-le, déverrouillez-le et recommencez.",
  deviceNotTrusted: "L’iPhone n’a pas répondu à « Se fier ».",
  deviceCancelled:
    "La copie a été annulée sur l’iPhone. Appuyez sur « Réessayer » quand vous voulez.",
  elapsed: "Écoulé : {t}",
  lessThanMinute: "moins d’une minute",
  actCapture:
    "Observation des connexions de l’iPhone pour les comparer à des serveurs de logiciels espions connus · encore {t}.",
  deepTitle: "Analyse approfondie",
  deepHold: "Ne les maintenez pas : cela appelle les urgences.",
  usbSlow:
    "Connexion lente (USB 2.0) : la copie peut prendre plus d’une heure. Un câble USB 3 l’accélère.",
  actCopy:
    "Copie des messages, réglages et applications dans un dossier temporaire de cet ordinateur. Gardez le téléphone branché et déverrouillé.",
  actDecrypt:
    "Déchiffrement de la copie avec votre mot de passe, uniquement sur cet ordinateur. Le mot de passe n’est enregistré nulle part.",
  actIndicators:
    "Comparaison de chaque fichier avec {n} indicateurs signés de logiciels espions et de stalkerwares connus, issus de sources publiques et d’Enigm.",
  actCleanup:
    "Suppression des fichiers temporaires de la copie. Cet ordinateur ne garde que le rapport, si vous choisissez de l’enregistrer.",
  statDiscarded: "médias ignorés",
  unlock: "Déverrouillez-le et acceptez l’alerte du téléphone.",
  error: "Impossible de terminer l’analyse. Réessayez.",
  nativeReport: "Analysé sur votre ordinateur",
  finishError:
    "La session n’a pas pu être fermée. Le rapport reste disponible. Attendez la fin de l’opération puis réessayez.",
  failNotAuthorized:
    "Le téléphone était indisponible : vérifiez qu’il est branché et déverrouillé, puis cherchez-le.",
  failAdbExpired:
    "La connexion USB avec le téléphone s’est fermée. Recherchez-le à nouveau pour recommencer.",
  failCopy:
    "La copie a échoué : gardez le téléphone branché et déverrouillé, sans mise à jour, puis recommencez.",
  failBusy:
    "Une analyse est déjà en cours : attendez qu’elle se termine ou annulez-la.",
  failAppleUsb:
    "Le service USB d’Apple manque : installez Apple Devices (Windows) ou usbmuxd (Linux).",
  failIphoneMissing:
    "iPhone introuvable : vérifiez qu’il est branché et déverrouillé (sous Windows, avec Apple Devices).",
  failAdbStart:
    "L’outil USB Android a mis trop de temps à démarrer. Réessayez.",
  failIosStart:
    "Le composant iPhone a mis trop de temps à démarrer (un antivirus ?). Réessayez.",
  passcode_retry: "Saisissez à nouveau le code",
  passcodeRetryNow:
    "L’iPhone a fermé la demande de code sans réponse : la copie recommence. Déverrouillez-le et saisissez le code quand il le demande.",
  waitLeft: "Temps d’attente restant : {t}",
  deviceTrustDenied: "« Se fier » a été refusé sur l’iPhone.",
  devicePasscodeTimeout:
    "L’iPhone n’a pas reçu le code à temps : appuyez sur « Réessayer » et saisissez-le.",
  androidAllow: "Acceptez « Autoriser le débogage USB » sur le téléphone.",
  androidAllowTimeout: "Le débogage USB n’a pas été autorisé sur le téléphone.",
  enginesMissing:
    "Des éléments d’Enigm Scan manquent (un antivirus ?) : retéléchargez-le sur scan.enigm.io.",
  noEngines:
    "Les moteurs USB ou forensiques sont indisponibles dans cette version. Les vérifications locales restent disponibles avec une couverture réduite.",
  files: "Preuves locales existantes",
  ready: "Prêt",
  capError:
    "Règles absentes, expirées ou invalides : chargez une mise à jour signée valide.",
  stepConnect: "Connecter",
  stepCopy: "Copie locale",
  stepExtract: "Extraire",
  stepAnalyze: "Analyser",
  stepReport: "Rapport",
  phoneTrustTitle: "Se fier à cet ordinateur ?",
  phoneTrustNo: "Ne pas se fier",
  phoneTrustYes: "Se fier",
  phonePasscode: "Saisissez le code",
  phoneKeep: "Laissez-le branché",
  noteCodeMaybe: "s’il est demandé, saisissez-le sur l’iPhone",
};
const de: AgentCopy = {
  backupError:
    "Das Backup ließ sich nicht entschlüsseln: Prüfen Sie das Passwort und versuchen Sie es erneut.",
  encryptedBackup: "Verschlüsseltes iOS-Backup",
  backupPassword: "Backup-Passwort",
  passwordHelp:
    "Wird nur lokal für diese Analyse verwendet und nicht gespeichert. Entschlüsselte Dateien werden mit der Sitzung gelöscht.",
  decrypting: "Verschlüsseltes Backup wird geöffnet",
  title: "Lokal analysieren",
  evidence: "Beweisordner auswählen",
  run: "Ausgewählte Daten analysieren",
  cancel: "Abbrechen",
  progress: "Analysefortschritt",
  pauseMotion: "Animationen pausieren",
  resumeMotion: "Animationen fortsetzen",
  pauseLabel: "Pausieren",
  resumeLabel: "Fortsetzen",
  acquiring: "Kopie auf Ihren Computer",
  analyzing: "Suche nach Spyware",
  forensics: "Genauere Prüfung",
  finalizing: "Ihr Bericht wird erstellt",
  network: "Verbindungen werden geprüft",
  capturing: "Verbindungen werden beobachtet",
  localProcessing: "Alles geschieht auf Ihrem Computer",
  completed: "Analyse abgeschlossen",
  failed: "Analyse konnte nicht abgeschlossen werden",
  consent: "Dieses Handy gehört mir oder der Besitzer hat es mir erlaubt",
  device: "Gerät",
  usb: "Verbundenes Telefon",
  deviceLocked:
    "Das iPhone war gesperrt: Entsperren Sie es und tippen Sie auf „Erneut versuchen“.",
  awaiting_trust: "Tippen Sie auf dem iPhone auf „Vertrauen“",
  awaiting_passcode: "Geben Sie den Code auf Ihrem iPhone ein",
  trustNow: "Entsperren Sie es und bestätigen Sie. Wir starten sofort.",
  passcodeNow: "Er erlaubt die Kopie. Es geht weiter, sobald Sie ihn eingeben.",
  deviceDisconnected:
    "Das iPhone wurde getrennt, neu gestartet oder wird aktualisiert: Warten Sie und starten Sie neu.",
  androidDisconnected:
    "Das Android-Gerät wurde getrennt: Schließen Sie es wieder an, entsperren Sie es und starten Sie neu.",
  deviceNotTrusted: "Das iPhone hat „Vertrauen“ nicht beantwortet.",
  deviceCancelled:
    "Die Kopie wurde auf dem iPhone abgebrochen. Tippen Sie auf „Erneut versuchen“.",
  elapsed: "Bisher {t}",
  lessThanMinute: "weniger als eine Minute",
  actCapture:
    "Die Verbindungen des iPhones werden beobachtet und mit bekannten Spyware-Servern abgeglichen · noch {t}.",
  deepTitle: "Tiefenprüfung",
  deepHold: "Nicht halten: Sonst startet ein Notruf.",
  usbSlow:
    "Langsame Verbindung (USB 2.0): Die Kopie kann über eine Stunde dauern. Ein USB‑3-Kabel beschleunigt sie.",
  actCopy:
    "Nachrichten, Einstellungen und Apps werden in einen temporären Ordner auf diesem Computer kopiert. Lassen Sie das Smartphone verbunden und entsperrt.",
  actDecrypt:
    "Die Kopie wird mit Ihrem Passwort entschlüsselt, nur auf diesem Computer. Das Passwort wird nirgends gespeichert.",
  actIndicators:
    "Jede Datei wird mit {n} signierten Indikatoren bekannter Spyware und Stalkerware abgeglichen, aus öffentlichen Quellen und von Enigm.",
  actCleanup:
    "Die temporären Dateien der Kopie werden gelöscht. Auf diesem Computer bleibt nur der Bericht, wenn Sie ihn speichern.",
  statDiscarded: "Medien übersprungen",
  unlock: "Entsperren Sie es und bestätigen Sie die Meldung auf dem Handy.",
  error:
    "Die Prüfung konnte nicht abgeschlossen werden. Versuchen Sie es erneut.",
  nativeReport: "Auf Ihrem Computer geprüft",
  finishError:
    "Die Sitzung konnte nicht geschlossen werden. Der Bericht bleibt verfügbar. Warten Sie auf das Ende des Vorgangs und versuchen Sie es erneut.",
  failNotAuthorized:
    "Das Smartphone war nicht verfügbar: Ist es verbunden und entsperrt? Suchen Sie es erneut.",
  failAdbExpired:
    "Die USB-Verbindung zum Smartphone wurde beendet. Suchen Sie es erneut.",
  failCopy:
    "Kopieren fehlgeschlagen: Lassen Sie das Smartphone verbunden und entsperrt, ohne Update.",
  failBusy:
    "Es läuft bereits eine Analyse: Warten Sie oder brechen Sie sie ab.",
  failAppleUsb:
    "Apples USB-Dienst fehlt: Installieren Sie Apple Devices (Windows) oder usbmuxd (Linux).",
  failIphoneMissing:
    "iPhone nicht gefunden: Ist es verbunden und entsperrt (unter Windows mit Apple Devices)?",
  failAdbStart:
    "Das USB-Werkzeug für Android startete zu langsam. Versuchen Sie es erneut.",
  failIosStart:
    "Die iPhone-Komponente startete zu langsam (Virenschutz?). Versuchen Sie es erneut.",
  passcode_retry: "Geben Sie den Code erneut ein",
  passcodeRetryNow:
    "Das iPhone hat die Code-Abfrage unbeantwortet geschlossen, daher beginnt die Kopie neu. Entsperren Sie es und geben Sie den Code ein, wenn es danach fragt.",
  waitLeft: "Verbleibende Wartezeit: {t}",
  deviceTrustDenied: "„Vertrauen“ wurde auf dem iPhone abgelehnt.",
  devicePasscodeTimeout:
    "Das iPhone erhielt den Code nicht rechtzeitig: Tippen Sie auf „Erneut versuchen“.",
  androidAllow: "Bestätigen Sie „USB-Debugging zulassen“ auf dem Smartphone.",
  androidAllowTimeout: "USB-Debugging wurde auf dem Smartphone nicht erlaubt.",
  enginesMissing:
    "Teile von Enigm Scan fehlen (Virenschutz?): Laden Sie es neu von scan.enigm.io.",
  noEngines:
    "USB- oder Forensik-Engines sind in diesem Build nicht verfügbar. Lokale Dateiprüfungen mit eingeschränkter Abdeckung sind möglich.",
  files: "Vorhandene lokale Belege",
  ready: "Bereit",
  capError:
    "Regeln fehlen, sind abgelaufen oder ungültig: Laden Sie ein gültiges signiertes Update.",
  stepConnect: "Verbinden",
  stepCopy: "Lokale Kopie",
  stepExtract: "Extrahieren",
  stepAnalyze: "Prüfen",
  stepReport: "Bericht",
  phoneTrustTitle: "Diesem Computer vertrauen?",
  phoneTrustNo: "Nicht vertrauen",
  phoneTrustYes: "Vertrauen",
  phonePasscode: "Code eingeben",
  phoneKeep: "Verbunden lassen",
  noteCodeMaybe: "falls gefragt, auf dem iPhone eingeben",
};
const it: AgentCopy = {
  backupError:
    "Il backup non è stato decifrato del tutto: verifica la password e riprova.",
  encryptedBackup: "Backup iOS cifrato",
  backupPassword: "Password del backup",
  passwordHelp:
    "Usata localmente per questa analisi, senza salvarla. I file decifrati vengono eliminati insieme alla sessione.",
  decrypting: "Apertura del backup cifrato",
  title: "Analizza localmente",
  evidence: "Scegli cartella delle prove",
  run: "Analizza dati selezionati",
  cancel: "Annulla",
  progress: "Avanzamento analisi",
  pauseMotion: "Metti in pausa le animazioni",
  resumeMotion: "Riprendi le animazioni",
  pauseLabel: "Pausa",
  resumeLabel: "Riprendi",
  acquiring: "Copia sul tuo computer",
  analyzing: "Ricerca di spyware",
  forensics: "Analisi approfondita",
  finalizing: "Preparazione del rapporto",
  network: "Controllo delle connessioni",
  capturing: "Osservazione delle connessioni",
  localProcessing: "Tutto avviene sul tuo computer",
  completed: "Analisi completata",
  failed: "Impossibile completare l’analisi",
  consent: "Questo telefono è mio o il proprietario mi ha dato il permesso",
  device: "Dispositivo",
  usb: "Telefono collegato",
  deviceLocked: "L’iPhone era bloccato: sbloccalo e premi «Riprova».",
  awaiting_trust: "Tocca «Autorizza» sul tuo iPhone",
  awaiting_passcode: "Inserisci il codice sul tuo iPhone",
  trustNow: "Sbloccalo e accetta. Iniziamo subito.",
  passcodeNow:
    "Serve ad autorizzare la copia. Continuiamo appena lo inserisci.",
  deviceDisconnected:
    "L’iPhone si è scollegato, riavviato o si sta aggiornando: attendi e ricomincia.",
  androidDisconnected:
    "L’Android si è scollegato: ricollegalo, sbloccalo e ricomincia.",
  deviceNotTrusted: "L’iPhone non ha risposto ad «Autorizza».",
  deviceCancelled:
    "La copia è stata annullata sull’iPhone. Premi «Riprova» quando vuoi.",
  elapsed: "Trascorso: {t}",
  lessThanMinute: "meno di un minuto",
  actCapture:
    "Osserviamo le connessioni dell’iPhone per confrontarle con server di spyware noti · ancora {t}.",
  deepTitle: "Analisi approfondita",
  deepHold: "Non tenerli premuti: chiameresti i soccorsi.",
  usbSlow:
    "Connessione lenta (USB 2.0): la copia può richiedere più di un’ora. Un cavo USB 3 la velocizza.",
  actCopy:
    "Copiamo messaggi, impostazioni e app in una cartella temporanea di questo computer. Tieni il telefono collegato e sbloccato.",
  actDecrypt:
    "Decifriamo la copia con la tua password, solo su questo computer. La password non viene salvata da nessuna parte.",
  actIndicators:
    "Confrontiamo ogni file con {n} indicatori firmati di spyware e stalkerware noti, da fonti pubbliche e di Enigm.",
  actCleanup:
    "Cancelliamo i file temporanei della copia. Su questo computer resta solo il rapporto, se decidi di salvarlo.",
  statDiscarded: "foto e video saltati",
  unlock: "Sbloccalo e accetta l’avviso sul telefono.",
  error: "Non è stato possibile completare l’analisi. Riprova.",
  nativeReport: "Analizzato sul tuo computer",
  finishError:
    "Non è stato possibile chiudere la sessione. Il rapporto resta disponibile. Attendi il completamento dell’operazione e riprova.",
  failNotAuthorized:
    "Il telefono non era disponibile: controlla che sia collegato e sbloccato, poi cercalo.",
  failAdbExpired:
    "La connessione USB con il telefono si è chiusa. Cercalo di nuovo per ricominciare.",
  failCopy:
    "Copia non riuscita: tieni il telefono collegato e sbloccato, senza aggiornarlo, e ricomincia.",
  failBusy: "C’è già un’analisi in corso: attendi che finisca o annullala.",
  failAppleUsb:
    "Manca il servizio USB di Apple: installa Apple Devices (Windows) o usbmuxd (Linux).",
  failIphoneMissing:
    "Non troviamo l’iPhone: controlla che sia collegato e sbloccato (su Windows, con Apple Devices).",
  failAdbStart:
    "Lo strumento USB per Android ha impiegato troppo ad avviarsi. Riprova.",
  failIosStart:
    "Il componente per iPhone ha impiegato troppo ad avviarsi (un antivirus?). Riprova.",
  passcode_retry: "Inserisci di nuovo il codice",
  passcodeRetryNow:
    "L’iPhone ha chiuso la richiesta del codice senza risposta, quindi la copia ricomincia. Sbloccalo e inserisci il codice quando lo chiede.",
  waitLeft: "Tempo di attesa rimanente: {t}",
  deviceTrustDenied: "«Autorizza» è stato rifiutato sull’iPhone.",
  devicePasscodeTimeout:
    "L’iPhone non ha ricevuto il codice in tempo: premi «Riprova» e inseriscilo.",
  androidAllow: "Accetta «Consentire il debug USB» sul telefono.",
  androidAllowTimeout: "Il debug USB non è stato consentito sul telefono.",
  enginesMissing:
    "Mancano parti di Enigm Scan (forse un antivirus): scaricalo di nuovo da scan.enigm.io.",
  noEngines:
    "I motori USB o forensi non sono disponibili in questa versione. Puoi verificare file locali con copertura ridotta.",
  files: "Prove locali esistenti",
  ready: "Pronto",
  capError:
    "Regole assenti, scadute o non valide: carica un aggiornamento firmato valido.",
  stepConnect: "Collega",
  stepCopy: "Copia locale",
  stepExtract: "Estrai",
  stepAnalyze: "Analizza",
  stepReport: "Rapporto",
  phoneTrustTitle: "Autorizzare questo computer?",
  phoneTrustNo: "Non autorizzare",
  phoneTrustYes: "Autorizza",
  phonePasscode: "Inserisci il codice",
  phoneKeep: "Lascialo collegato",
  noteCodeMaybe: "se richiesto, inseriscilo sull’iPhone",
};
const pt: AgentCopy = {
  backupError:
    "Não foi possível decifrar toda a cópia: verifique a palavra-passe e tente novamente.",
  encryptedBackup: "Cópia iOS cifrada",
  backupPassword: "Palavra-passe da cópia",
  passwordHelp:
    "Usada localmente nesta análise, sem ser guardada. Os ficheiros decifrados são eliminados com a sessão.",
  decrypting: "A abrir a cópia encriptada",
  title: "Analisar localmente",
  evidence: "Escolher pasta de evidências",
  run: "Analisar dados selecionados",
  cancel: "Cancelar",
  progress: "Progresso da análise",
  pauseMotion: "Pausar animações",
  resumeMotion: "Retomar animações",
  pauseLabel: "Pausar",
  resumeLabel: "Retomar",
  acquiring: "A copiar para o seu computador",
  analyzing: "À procura de spyware",
  forensics: "Análise aprofundada",
  finalizing: "A preparar o seu relatório",
  network: "A verificar ligações",
  capturing: "A observar ligações",
  localProcessing: "Tudo acontece no seu computador",
  completed: "Análise concluída",
  failed: "Não foi possível concluir a análise",
  consent: "Este telemóvel é meu ou o dono deu-me autorização",
  device: "Dispositivo",
  usb: "Telefone ligado",
  deviceLocked:
    "O iPhone estava bloqueado: desbloqueie-o e prima «Tentar novamente».",
  awaiting_trust: "Toque em «Confiar» no seu iPhone",
  awaiting_passcode: "Introduza o código no seu iPhone",
  trustNow: "Desbloqueie-o e aceite. Começamos de imediato.",
  passcodeNow:
    "Serve para autorizar a cópia. Continuamos assim que o introduzires.",
  deviceDisconnected:
    "O iPhone desligou-se, reiniciou ou está a atualizar-se: aguarde e recomece.",
  androidDisconnected:
    "O Android desligou-se: volte a ligá-lo, desbloqueie-o e recomece.",
  deviceNotTrusted: "O iPhone não respondeu a «Confiar».",
  deviceCancelled:
    "A cópia foi cancelada no iPhone. Prima «Tentar novamente» quando quiser.",
  elapsed: "Decorrido: {t}",
  lessThanMinute: "menos de um minuto",
  actCapture:
    "A observar as ligações do iPhone para as comparar com servidores de spyware conhecidos · faltam {t}.",
  deepTitle: "Análise profunda",
  deepHold: "Não os mantenha premidos: ligaria para a emergência.",
  usbSlow:
    "Ligação lenta (USB 2.0): a cópia pode demorar mais de uma hora. Um cabo USB 3 acelera-a.",
  actCopy:
    "A copiar mensagens, definições e apps para uma pasta temporária deste computador. Mantenha o telemóvel ligado e desbloqueado.",
  actDecrypt:
    "A desencriptar a cópia com a sua palavra-passe, só neste computador. A palavra-passe não fica guardada em lado nenhum.",
  actIndicators:
    "A comparar cada ficheiro com {n} indicadores assinados de spyware e stalkerware conhecidos, de fontes públicas e da Enigm.",
  actCleanup:
    "A apagar os ficheiros temporários da cópia. Este computador só guarda o relatório, se decidir guardá-lo.",
  statDiscarded: "fotos e vídeos saltados",
  unlock: "Desbloqueie-o e aceite o aviso no telemóvel.",
  error: "Não foi possível concluir a análise. Tente novamente.",
  nativeReport: "Analisado no seu computador",
  finishError:
    "Não foi possível encerrar a sessão. O relatório continua disponível. Aguarda o fim da operação e tenta novamente.",
  failNotAuthorized:
    "O telemóvel não estava disponível: confirme que está ligado e desbloqueado e procure-o.",
  failAdbExpired:
    "A ligação USB com o telemóvel fechou-se. Procure-o de novo para recomeçar.",
  failCopy:
    "A cópia falhou: mantenha o telemóvel ligado e desbloqueado, sem o atualizar, e recomece.",
  failBusy: "Já há uma análise em curso: aguarde que termine ou cancele-a.",
  failAppleUsb:
    "Falta o serviço USB da Apple: instale o Apple Devices (Windows) ou o usbmuxd (Linux).",
  failIphoneMissing:
    "Não encontramos o iPhone: ligue-o e desbloqueie-o (no Windows, com o Apple Devices).",
  failAdbStart:
    "A ferramenta USB do Android demorou a arrancar. Tente novamente.",
  failIosStart:
    "O componente do iPhone demorou a arrancar (talvez um antivírus). Tente novamente.",
  passcode_retry: "Introduza o código de novo",
  passcodeRetryNow:
    "O iPhone fechou o pedido do código sem resposta, por isso a cópia recomeça. Desbloqueie-o e introduza o código quando o pedir.",
  waitLeft: "Tempo de espera restante: {t}",
  deviceTrustDenied: "«Confiar» foi recusado no iPhone.",
  devicePasscodeTimeout:
    "O iPhone não recebeu o código a tempo: prima «Tentar novamente» e introduza-o.",
  androidAllow: "Aceite «Permitir depuração USB» no telemóvel.",
  androidAllowTimeout: "A depuração USB não foi permitida no telemóvel.",
  enginesMissing:
    "Faltam partes do Enigm Scan (talvez um antivírus): descarregue-o de novo em scan.enigm.io.",
  noEngines:
    "Os motores USB ou forenses não estão disponíveis nesta compilação. As verificações locais continuam disponíveis com cobertura reduzida.",
  files: "Evidências locais existentes",
  ready: "Pronto",
  capError:
    "Regras indisponíveis, expiradas ou inválidas: carregue uma atualização assinada válida.",
  stepConnect: "Ligar",
  stepCopy: "Cópia local",
  stepExtract: "Extrair",
  stepAnalyze: "Analisar",
  stepReport: "Relatório",
  phoneTrustTitle: "Confiar neste computador?",
  phoneTrustNo: "Não confiar",
  phoneTrustYes: "Confiar",
  phonePasscode: "Introduza o código",
  phoneKeep: "Deixe-o ligado",
  noteCodeMaybe: "se for pedido, introduza-o no iPhone",
};
export const agentDictionaries: Record<Language, AgentCopy> = {
  en,
  es,
  fr,
  de,
  it,
  pt,
};
