import type { Language } from "./i18n";

/** Copy for the guided journey: get the app, link it, connect the phone. */
export type FlowCopy = {
  /** After the download: open the app. */
  openTitle: string;
  openMac: string;
  openWindows: string;
  openLinux: string;
  openAfter: string;
  /** Optional checks offered before starting, the same way on both phones. */
  optionsLabel: string;
  optionNetwork: string;
  optionNetworkIos: string;
  optionNetworkAndroid: string;
  optionDeep: string;
  optionDeepHelp: string;
  /** Shown under the deep check once chosen: press the buttons before starting. */
  optionDeepSteps: string;
  recommended: string;
  aboutVersion: string;
  aboutBody: string;
  aboutReleased: string;
  scrollMore: string;
  pdfSaved: string;
  deepReadyHint: string;
  deepTrustHint: string;
  /** While the app connects to an iPhone it found, before "Trust". */
  pairingHint: string;
  deepFailed: string;
  /** Short lines for the progress card: what is being done right now. */
  cardExtracting: string;
  cardExtracted: string;
  cardObserving: string;
  cardDiagnostics: string;
  cardApps: string;
  cardConnections: string;
  cardComparing: string;
  cardForensics: string;
  cardNetwork: string;
  cardReport: string;
  /** Estimated time left to finish the step under way, shown now and
   *  then in place of what is being done. */
  cardLeft: string;
  /** After Trust, before the copy: the owner starts the deep check. */
  deepWaitTitle: string;
  deepWaitHint: string;
  deepUnlockHint: string;
  deepConfirmedTitle: string;
  deepConfirmedHint: string;
  deepSkip: string;
  /** Closing the app: everything of the session was deleted. */
  closeNow: string;
  welcomeTitle: string;
  welcomeBody: string;
  welcomeAction: string;
  /** A newer version on the website: {version} is its number. */
  updateTitle: string;
  updateBody: string;
  updateAction: string;
  /** The phone step. */
  connectHelp: string;
  readyIos: string;
  readyAndroid: string;
  readyTitle: string;
  /** Android's own USB debugging prompt, as the phone shows it. */
  trustAndroid: string;
  trustAndroidNow: string;
  usbDebugTitle: string;
  usbDebugBody: string;
  usbDebugAlways: string;
  usbDebugCancel: string;
  usbDebugAllow: string;
  /** The banner shown on the phone once it is detected. */
  bannerReady: string;
  bannerUnlock: string;
  /** What happens after the download, step by step. */
  nextTitle: string;
  viaUsb: string;
  deviceId: string;
  factPercent: string;
  factCopied: string;
  factApps: string;
  factApp: string;
  factObserved: string;
  factConnections: string;
  factConnection: string;
  factSigned: string;
  factFiles: string;
  factFile: string;
  factChecks: string;
  factCheck: string;
  factAnalyzed: string;
  factAnalyzedOne: string;
  factElapsed: string;
  checkTitle: string;
  chkCable: string;
  chkPort: string;
  chkUnlock: string;
  chkAwake: string;
  chkApprove: string;
  chkRetry: string;
  /**
   * Windows without Apple's USB service: what an iPhone needs first. One
   * line; {link} becomes the Microsoft Store link "Apple Devices".
   */
  appleDevicesNote: string;
  chkAppleDevices: string;
  /** Linux without usbmuxd. */
  usbmuxdNote: string;
  chkUsbmuxd: string;
  /** Android's Developer options screen, as the phone shows it. */
  devTitle: string;
  devMain: string;
  devSection: string;
  devUsb: string;
  devUsbHint: string;
  /** iPhone's Trust alert body. */
  trustBody: string;
  /** Beside the phone while it is still unknown. */
  asideIos: string;
  asideAndroid: string;
  searchingHint: string;
  problemUnplugged: [string, string];
  problemLocked: [string, string];
  problemTrust: [string, string];
  problemError: [string, string];
  tryAgain: string;
  notFoundTitle: string;
  notFoundHelp: string;
  /** The message at the top when a search finds no phone. */
  notFoundMessage: string;
  searchAgain: string;
  downloadAgain: string;
  changeSystem: string;
  next: [string, string, string, string];
};

export const flowCopy: Record<Language, FlowCopy> = {
  es: {
    optionsLabel: "Opciones del análisis",
    optionNetwork: "Revisar también sus conexiones",
    optionNetworkIos:
      "Observa el tráfico del iPhone mientras se copia, al menos 2 minutos.",
    optionNetworkAndroid:
      "Revisa sus conexiones y qué apps envían datos en segundo plano. No añade espera.",
    optionDeep: "Análisis profundo",
    optionDeepHelp:
      "Revisa los registros de apagado y del sistema del iPhone. Añade unos 10 minutos.",
    recommended: "Recomendado",
    aboutVersion: "Versión {v}",
    aboutBody: "Detección de spyware para iPhone y Android",
    aboutReleased: "Publicada el {d}",
    scrollMore: "Ver detalles",
    pdfSaved: "Informe guardado",
    deepReadyHint: "Activado. Ya puedes empezar el análisis.",
    deepTrustHint: "Pulsa «Confiar» en el iPhone y escribe tu código.",
    pairingHint: "Conectando con el iPhone…",
    deepFailed:
      "No se pudo activar el análisis profundo. Vuelve a marcarlo para intentarlo de nuevo.",
    optionDeepSteps:
      "Te pediremos pulsar a la vez tres botones del iPhone. Podrás empezar cuando el iPhone lo confirme.",
    cardExtracting: "Extrayendo datos",
    cardExtracted: "Extracción completa",
    cardDiagnostics: "Esperando diagnóstico",
    cardApps: "Revisando apps",
    cardConnections: "Revisando conexiones",
    cardReport: "Preparando el informe",
    cardLeft: "Quedan unos {t}",
    cardComparing: "Comparando indicadores",
    cardForensics: "Revisando el sistema",
    cardNetwork: "Analizando la red",
    cardObserving: "Observando la red",
    deepWaitTitle: "Activa el análisis profundo",
    deepWaitHint:
      "Pulsa a la vez los tres botones marcados en el iPhone y suéltalos al notar la vibración. No los mantengas: llamarías a emergencias.",
    deepUnlockHint:
      "Desbloquea el iPhone y déjalo con la pantalla encendida: bloqueado no deja ver si ya pulsaste los botones.",
    deepConfirmedTitle: "Análisis profundo activado",
    deepConfirmedHint: "El iPhone prepara el registro. Empezamos la copia.",
    deepSkip: "Seguir sin análisis profundo",
    closeNow: "Cerrar",
    welcomeTitle: "Bienvenido a Enigm Scan",
    welcomeBody:
      "Revisa tu iPhone o Android en busca de spyware conocido. Tus datos nunca salen de este ordenador y se borran al cerrar la app.",
    welcomeAction: "Analizar mi móvil",
    updateTitle: "Hay una nueva versión de Enigm Scan",
    updateBody:
      "La versión {version} ya está disponible. Descarga la nueva desde la web y elimina esta para analizar con las últimas mejoras.",
    updateAction: "Descargar",
    openTitle: "Abre Enigm Scan",
    openMac: "Abre el archivo .dmg y haz doble clic en Enigm Scan.",
    openWindows: "Descomprime el archivo .zip y abre Enigm Scan.",
    openLinux: "Da permiso de ejecución al AppImage y ábrelo.",
    openAfter: "Al abrirla, la app te guía paso a paso.",
    connectHelp:
      "Conéctalo al ordenador con un cable USB de datos y deja la pantalla desbloqueada. Si puedes, usa el cable original: algunos cables solo cargan.",
    readyIos:
      "Tu iPhone ya confía en este ordenador. Al empezar te pedirá el código; después, déjalo conectado hasta el final.",
    readyAndroid:
      "La depuración USB ya está permitida. Deja el móvil conectado hasta el final.",
    readyTitle: "Todo listo",
    trustAndroid: "Permite la depuración USB",
    trustAndroidNow:
      "Acepta el aviso en la pantalla de tu móvil. Empezamos al instante.",
    usbDebugTitle: "¿Permitir depuración USB?",
    usbDebugBody: "Huella digital de la clave RSA del ordenador:",
    usbDebugAlways: "Permitir siempre desde este ordenador",
    usbDebugCancel: "Cancelar",
    usbDebugAllow: "Permitir",
    bannerReady: "Conectado a tu ordenador",
    bannerUnlock: "Desbloquéalo para continuar",
    downloadAgain: "Volver a descargar",
    changeSystem: "Cambiar",
    notFoundTitle: "Aún no vemos tu móvil",
    notFoundHelp:
      "Revisa que el cable transmita datos y que la pantalla esté desbloqueada. En Android, activa también la depuración USB.",
    notFoundMessage: "No se ha encontrado ningún móvil.",
    searchAgain: "Buscar de nuevo",
    tryAgain: "Reintentar",
    problemUnplugged: ["Cable desconectado", "Vuelve a conectarlo para seguir"],
    problemLocked: ["Móvil bloqueado", "Desbloquéalo para seguir"],
    problemTrust: ["Sin autorización", "Acepta el aviso en el móvil"],
    problemError: ["Algo ha fallado", "Revisa el mensaje en el ordenador"],
    searchingHint:
      "Buscando tu móvil… Si el móvil pide «Permitir depuración USB» o «Confiar», acéptalo.",
    devTitle: "Opciones de desarrollador",
    devMain: "Usar opciones de desarrollador",
    devSection: "Depuración",
    devUsb: "Depuración USB",
    devUsbHint: "Modo de depuración cuando el USB está conectado",
    trustBody:
      "Tus ajustes y datos estarán accesibles desde este ordenador cuando esté conectado.",
    asideIos: "Pulsa «Confiar» y escribe tu código.",
    asideAndroid: "Activa «Depuración USB» en Opciones de desarrollador.",
    checkTitle: "Revisa",
    chkCable: "Un cable USB de datos, no solo de carga",
    chkPort: "Conéctalo directo al ordenador, sin adaptadores",
    chkUnlock: "El móvil desbloqueado",
    chkAwake: "La pantalla encendida hasta que empiece la copia",
    chkApprove: "«Confiar» en iPhone o la depuración USB en Android, aceptados",
    chkRetry: "Si lo rechazaste, desconecta y vuelve a conectar el cable",
    appleDevicesNote: "Para un iPhone, instala antes {link}.",
    chkAppleDevices: "Apple Devices instalado, para un iPhone",
    usbmuxdNote: "Para un iPhone, instala antes usbmuxd.",
    chkUsbmuxd: "usbmuxd instalado, para un iPhone",
    viaUsb: "Conectado por USB",
    deviceId: "Identificador",
    factPercent: "extraído",
    factCopied: "copiados",
    factApps: "apps revisadas",
    factApp: "app revisada",
    factObserved: "red observada",
    factConnections: "conexiones revisadas",
    factConnection: "conexión revisada",
    factChecks: "comprobaciones",
    factCheck: "comprobación",
    factAnalyzed: "conexiones analizadas",
    factAnalyzedOne: "conexión analizada",
    factSigned: "indicadores firmados",
    factFiles: "archivos revisados",
    factFile: "archivo revisado",
    factElapsed: "transcurrido",
    nextTitle: "Después, sin salir de tu ordenador",
    next: [
      "Conecta el móvil con un cable y acepta su aviso.",
      "Una copia temporal en tu ordenador. Nada sale de él.",
      "Tu ordenador la compara con indicadores de spyware conocido.",
      "Un resultado claro, en PDF si quieres. La copia se borra al terminar.",
    ],
  },
  en: {
    optionsLabel: "Scan options",
    optionNetwork: "Also check its connections",
    optionNetworkIos:
      "Watches the iPhone’s traffic while it copies, for at least 2 minutes.",
    optionNetworkAndroid:
      "Checks its connections and which apps send data in the background. Adds no waiting.",
    optionDeep: "Deep check",
    optionDeepHelp:
      "Reviews the iPhone’s shutdown and system logs. Adds about 10 minutes.",
    recommended: "Recommended",
    aboutVersion: "Version {v}",
    aboutBody: "Spyware detection for iPhone and Android",
    aboutReleased: "Released {d}",
    scrollMore: "See details",
    pdfSaved: "Report saved",
    deepReadyHint: "Turned on. You can start the scan.",
    deepTrustHint: "Tap “Trust” on the iPhone and enter your passcode.",
    pairingHint: "Connecting to the iPhone…",
    deepFailed:
      "The deep check could not be turned on. Tick it again to try once more.",
    optionDeepSteps:
      "We’ll ask you to press three iPhone buttons at the same time. You can start once the iPhone confirms it.",
    cardExtracting: "Extracting data",
    cardExtracted: "Extraction complete",
    cardDiagnostics: "Waiting for diagnostics",
    cardApps: "Checking apps",
    cardConnections: "Checking connections",
    cardReport: "Preparing the report",
    cardLeft: "About {t} left",
    cardComparing: "Comparing indicators",
    cardForensics: "Checking the system",
    cardNetwork: "Analyzing the network",
    cardObserving: "Watching the network",
    deepWaitTitle: "Start the deep check",
    deepWaitHint:
      "Press the three marked buttons on the iPhone at the same time and release them when you feel the vibration. Don’t hold them: that calls emergency services.",
    deepUnlockHint:
      "Unlock the iPhone and keep its screen on: while locked, it does not show whether you pressed the buttons.",
    deepConfirmedTitle: "Deep check started",
    deepConfirmedHint: "The iPhone is preparing the log. Starting the copy.",
    deepSkip: "Continue without the deep check",
    closeNow: "Close",
    welcomeTitle: "Welcome to Enigm Scan",
    welcomeBody:
      "Checks your iPhone or Android for known spyware. Your data never leaves this computer and is deleted when you close the app.",
    welcomeAction: "Scan my phone",
    updateTitle: "A new version of Enigm Scan is out",
    updateBody:
      "Version {version} is out. Download the new one from the website and delete this one to scan with the latest improvements.",
    updateAction: "Download",
    openTitle: "Open Enigm Scan",
    openMac: "Open the .dmg file and double-click Enigm Scan.",
    openWindows: "Unzip the .zip file and open Enigm Scan.",
    openLinux: "Make the AppImage executable and open it.",
    openAfter: "Once it opens, the app guides you step by step.",
    connectHelp:
      "Plug it into the computer with a USB data cable and keep the screen unlocked. Use the original cable if you can: some cables only charge.",
    readyIos:
      "Your iPhone already trusts this computer. When you start, it will ask for its passcode; then leave it connected until the end.",
    readyAndroid:
      "USB debugging is already allowed. Leave the phone connected until the end.",
    readyTitle: "All set",
    trustAndroid: "Allow USB debugging",
    trustAndroidNow:
      "Accept the prompt on your phone’s screen. We start right away.",
    usbDebugTitle: "Allow USB debugging?",
    usbDebugBody: "The computer’s RSA key fingerprint is:",
    usbDebugAlways: "Always allow from this computer",
    usbDebugCancel: "Cancel",
    usbDebugAllow: "Allow",
    bannerReady: "Connected to your computer",
    bannerUnlock: "Unlock it to continue",
    downloadAgain: "Download again",
    changeSystem: "Change",
    notFoundTitle: "We can’t see your phone yet",
    notFoundHelp:
      "Check that the cable carries data and the screen is unlocked. On Android, also turn on USB debugging.",
    notFoundMessage: "No phone was found.",
    searchAgain: "Search again",
    tryAgain: "Try again",
    problemUnplugged: ["Cable unplugged", "Plug it back in to continue"],
    problemLocked: ["Phone locked", "Unlock it to continue"],
    problemTrust: ["Not authorised", "Accept the prompt on the phone"],
    problemError: ["Something went wrong", "See the message on your computer"],
    searchingHint:
      "Looking for your phone… If the phone asks to “Allow USB debugging” or to “Trust”, accept it.",
    devTitle: "Developer options",
    devMain: "Use developer options",
    devSection: "Debugging",
    devUsb: "USB debugging",
    devUsbHint: "Debug mode when USB is connected",
    trustBody:
      "Your settings and data will be accessible from this computer when connected.",
    asideIos: "Tap “Trust” and enter your passcode.",
    asideAndroid: "Turn on “USB debugging” in Developer options.",
    checkTitle: "Check",
    chkCable: "A USB data cable, not a charge-only one",
    chkPort: "Plugged straight into the computer, no adapters",
    chkUnlock: "The phone unlocked",
    chkAwake: "The screen on until the copy starts",
    chkApprove: "“Trust” on iPhone or USB debugging on Android, accepted",
    chkRetry: "If you declined, unplug and plug the cable back in",
    appleDevicesNote: "For an iPhone, first install {link}.",
    chkAppleDevices: "Apple Devices installed, for an iPhone",
    usbmuxdNote: "For an iPhone, first install usbmuxd.",
    chkUsbmuxd: "usbmuxd installed, for an iPhone",
    viaUsb: "Connected over USB",
    deviceId: "Identifier",
    factPercent: "extracted",
    factCopied: "copied",
    factApps: "apps checked",
    factApp: "app checked",
    factObserved: "network observed",
    factConnections: "connections checked",
    factConnection: "connection checked",
    factChecks: "checks",
    factCheck: "check",
    factAnalyzed: "connections analyzed",
    factAnalyzedOne: "connection analyzed",
    factSigned: "signed indicators",
    factFiles: "files checked",
    factFile: "file checked",
    factElapsed: "elapsed",
    nextTitle: "Then, without leaving your computer",
    next: [
      "Plug in the phone with a cable and accept its prompt.",
      "A temporary copy on your computer. Nothing leaves it.",
      "Your computer checks it against known spyware indicators.",
      "A clear result, as a PDF if you like. The copy is deleted at the end.",
    ],
  },
  fr: {
    optionsLabel: "Options de l’analyse",
    optionNetwork: "Vérifier aussi ses connexions",
    optionNetworkIos:
      "Observe le trafic de l’iPhone pendant la copie, au moins 2 minutes.",
    optionNetworkAndroid:
      "Vérifie ses connexions et les applications qui envoient des données en arrière-plan. Sans attente.",
    optionDeep: "Analyse approfondie",
    optionDeepHelp:
      "Examine les journaux d’arrêt et du système de l’iPhone. Comptez environ 10 minutes de plus.",
    recommended: "Recommandé",
    aboutVersion: "Version {v}",
    aboutBody: "Détection de logiciels espions pour iPhone et Android",
    aboutReleased: "Publiée le {d}",
    scrollMore: "Voir les détails",
    pdfSaved: "Rapport enregistré",
    deepReadyHint: "Activée. Vous pouvez lancer l’analyse.",
    deepTrustHint: "Touchez « Se fier » sur l’iPhone et saisissez votre code.",
    pairingHint: "Connexion à l’iPhone…",
    deepFailed:
      "L’analyse approfondie n’a pas pu être activée. Cochez-la de nouveau pour réessayer.",
    optionDeepSteps:
      "Nous vous demanderons d’appuyer en même temps sur trois boutons de l’iPhone. Vous pourrez commencer dès que l’iPhone le confirme.",
    cardExtracting: "Extraction des données",
    cardExtracted: "Extraction terminée",
    cardDiagnostics: "Attente du diagnostic",
    cardApps: "Vérification des applis",
    cardConnections: "Vérification des connexions",
    cardReport: "Préparation du rapport",
    cardLeft: "Encore environ {t}",
    cardComparing: "Comparaison des indicateurs",
    cardForensics: "Vérification du système",
    cardNetwork: "Analyse du réseau",
    cardObserving: "Observation du réseau",
    deepWaitTitle: "Lancez l’analyse approfondie",
    deepWaitHint:
      "Appuyez en même temps sur les trois boutons indiqués sur l’iPhone et relâchez-les dès que vous sentez la vibration. Ne les maintenez pas : cela appellerait les secours.",
    deepUnlockHint:
      "Déverrouillez l’iPhone et gardez l’écran allumé : verrouillé, il ne montre pas si vous avez appuyé sur les boutons.",
    deepConfirmedTitle: "Analyse approfondie lancée",
    deepConfirmedHint: "L’iPhone prépare le journal. La copie commence.",
    deepSkip: "Continuer sans l’analyse approfondie",
    closeNow: "Fermer",
    welcomeTitle: "Bienvenue dans Enigm Scan",
    welcomeBody:
      "Vérifie si votre iPhone ou Android contient un logiciel espion connu. Vos données ne quittent jamais cet ordinateur et sont effacées à la fermeture de l’app.",
    welcomeAction: "Analyser mon téléphone",
    updateTitle: "Nouvelle version d’Enigm Scan",
    updateBody:
      "La version {version} est sortie. Téléchargez la nouvelle sur le site et supprimez celle-ci pour analyser avec les dernières améliorations.",
    updateAction: "Télécharger",
    openTitle: "Ouvrez Enigm Scan",
    openMac: "Ouvrez le fichier .dmg et double-cliquez sur Enigm Scan.",
    openWindows: "Décompressez le fichier .zip et ouvrez Enigm Scan.",
    openLinux: "Rendez l’AppImage exécutable et ouvrez-la.",
    openAfter: "Une fois ouverte, l’app vous guide pas à pas.",
    connectHelp:
      "Branchez-le à l’ordinateur avec un câble USB de données et gardez l’écran déverrouillé. Utilisez si possible le câble d’origine : certains câbles ne font que charger.",
    readyIos:
      "Votre iPhone fait déjà confiance à cet ordinateur. Au démarrage, il vous demandera votre code ; ensuite, laissez-le branché jusqu’à la fin.",
    readyAndroid:
      "Le débogage USB est déjà autorisé. Laissez le téléphone branché jusqu’à la fin.",
    readyTitle: "Tout est prêt",
    trustAndroid: "Autorisez le débogage USB",
    trustAndroidNow:
      "Acceptez le message sur l’écran du téléphone. Nous commençons aussitôt.",
    usbDebugTitle: "Autoriser le débogage USB ?",
    usbDebugBody: "Empreinte numérique de la clé RSA de l’ordinateur :",
    usbDebugAlways: "Toujours autoriser sur cet ordinateur",
    usbDebugCancel: "Annuler",
    usbDebugAllow: "Autoriser",
    bannerReady: "Connecté à votre ordinateur",
    bannerUnlock: "Déverrouillez-le pour continuer",
    downloadAgain: "Télécharger à nouveau",
    changeSystem: "Changer",
    notFoundTitle: "Nous ne voyons pas encore votre téléphone",
    notFoundHelp:
      "Vérifiez que le câble transmet des données et que l’écran est déverrouillé. Sur Android, activez aussi le débogage USB.",
    notFoundMessage: "Aucun téléphone n’a été trouvé.",
    searchAgain: "Rechercher à nouveau",
    tryAgain: "Réessayer",
    problemUnplugged: ["Câble débranché", "Rebranchez-le pour continuer"],
    problemLocked: ["Téléphone verrouillé", "Déverrouillez-le pour continuer"],
    problemTrust: ["Non autorisé", "Acceptez le message sur le téléphone"],
    problemError: [
      "Un problème est survenu",
      "Voir le message sur l’ordinateur",
    ],
    searchingHint:
      "Recherche de votre téléphone… Si le téléphone demande « Autoriser le débogage USB » ou « Se fier », acceptez.",
    devTitle: "Options pour les développeurs",
    devMain: "Utiliser les options pour les développeurs",
    devSection: "Débogage",
    devUsb: "Débogage USB",
    devUsbHint: "Mode débogage lorsqu’un câble USB est connecté",
    trustBody:
      "Vos réglages et données seront accessibles depuis cet ordinateur lorsqu’il est connecté.",
    asideIos: "Touchez « Se fier » et saisissez votre code.",
    asideAndroid:
      "Activez « Débogage USB » dans les options pour les développeurs.",
    checkTitle: "Vérifiez",
    chkCable: "Un câble USB de données, pas seulement de charge",
    chkPort: "Branché directement à l’ordinateur, sans adaptateur",
    chkUnlock: "Le téléphone déverrouillé",
    chkAwake: "L’écran allumé jusqu’au début de la copie",
    chkApprove:
      "« Se fier » sur iPhone ou le débogage USB sur Android, acceptés",
    chkRetry: "Si vous avez refusé, débranchez puis rebranchez le câble",
    appleDevicesNote: "Pour un iPhone, installez d’abord {link}.",
    chkAppleDevices: "Apple Devices installé, pour un iPhone",
    usbmuxdNote: "Pour un iPhone, installez d’abord usbmuxd.",
    chkUsbmuxd: "usbmuxd installé, pour un iPhone",
    viaUsb: "Connecté en USB",
    deviceId: "Identifiant",
    factPercent: "extrait",
    factCopied: "copiés",
    factApps: "applis vérifiées",
    factApp: "appli vérifiée",
    factObserved: "réseau observé",
    factConnections: "connexions vérifiées",
    factConnection: "connexion vérifiée",
    factChecks: "vérifications",
    factCheck: "vérification",
    factAnalyzed: "connexions analysées",
    factAnalyzedOne: "connexion analysée",
    factSigned: "indicateurs signés",
    factFiles: "fichiers vérifiés",
    factFile: "fichier vérifié",
    factElapsed: "écoulé",
    nextTitle: "Ensuite, sans quitter votre ordinateur",
    next: [
      "Branchez le téléphone avec un câble et acceptez son message.",
      "Une copie temporaire sur votre ordinateur. Rien n’en sort.",
      "Votre ordinateur la compare à des indicateurs de logiciels espions connus.",
      "Un résultat clair, en PDF si vous le souhaitez. La copie est effacée à la fin.",
    ],
  },
  de: {
    optionsLabel: "Analyseoptionen",
    optionNetwork: "Auch seine Verbindungen prüfen",
    optionNetworkIos:
      "Beobachtet den Datenverkehr des iPhones während des Kopierens, mindestens 2 Minuten.",
    optionNetworkAndroid:
      "Prüft die Verbindungen und welche Apps im Hintergrund Daten senden. Ohne Wartezeit.",
    optionDeep: "Tiefenprüfung",
    optionDeepHelp:
      "Prüft das Ausschalt- und das Systemprotokoll des iPhones. Dauert etwa 10 Minuten länger.",
    recommended: "Empfohlen",
    aboutVersion: "Version {v}",
    aboutBody: "Spyware-Erkennung für iPhone und Android",
    aboutReleased: "Veröffentlicht am {d}",
    scrollMore: "Details anzeigen",
    pdfSaved: "Bericht gespeichert",
    deepReadyHint: "Aktiviert. Sie können die Analyse starten.",
    deepTrustHint:
      "Tippen Sie auf dem iPhone auf „Vertrauen“ und geben Sie Ihren Code ein.",
    pairingHint: "Verbindung zum iPhone wird hergestellt …",
    deepFailed:
      "Die Tiefenprüfung ließ sich nicht aktivieren. Wählen Sie sie erneut aus.",
    optionDeepSteps:
      "Wir bitten Sie, gleichzeitig drei Tasten am iPhone zu drücken. Sie können starten, sobald das iPhone es bestätigt.",
    cardExtracting: "Daten werden extrahiert",
    cardExtracted: "Extraktion abgeschlossen",
    cardDiagnostics: "Warten auf Diagnose",
    cardApps: "Apps werden geprüft",
    cardConnections: "Verbindungen werden geprüft",
    cardReport: "Bericht wird erstellt",
    cardLeft: "Noch etwa {t}",
    cardComparing: "Indikatoren werden verglichen",
    cardForensics: "System wird geprüft",
    cardNetwork: "Netzwerk wird analysiert",
    cardObserving: "Netzwerk wird beobachtet",
    deepWaitTitle: "Tiefenprüfung starten",
    deepWaitHint:
      "Drücken Sie gleichzeitig die drei markierten Tasten am iPhone und lassen Sie sie los, sobald Sie die Vibration spüren. Nicht gedrückt halten: Das ruft den Notruf an.",
    deepUnlockHint:
      "Entsperren Sie das iPhone und lassen Sie den Bildschirm an: Gesperrt zeigt es nicht, ob Sie die Tasten gedrückt haben.",
    deepConfirmedTitle: "Tiefenprüfung gestartet",
    deepConfirmedHint:
      "Das iPhone bereitet das Protokoll vor. Die Kopie beginnt.",
    deepSkip: "Ohne Tiefenprüfung fortfahren",
    closeNow: "Schließen",
    welcomeTitle: "Willkommen bei Enigm Scan",
    welcomeBody:
      "Prüft Ihr iPhone oder Android-Gerät auf bekannte Spyware. Ihre Daten verlassen diesen Computer nie und werden beim Schließen der App gelöscht.",
    welcomeAction: "Mein Telefon prüfen",
    updateTitle: "Neue Version von Enigm Scan",
    updateBody:
      "Version {version} ist erschienen. Laden Sie die neue von der Website herunter und löschen Sie diese, um mit den neuesten Verbesserungen zu prüfen.",
    updateAction: "Herunterladen",
    openTitle: "Öffnen Sie Enigm Scan",
    openMac: "Öffnen Sie die .dmg-Datei und doppelklicken Sie auf Enigm Scan.",
    openWindows: "Entpacken Sie die .zip-Datei und öffnen Sie Enigm Scan.",
    openLinux: "Machen Sie das AppImage ausführbar und öffnen Sie es.",
    openAfter: "Danach führt Sie die App Schritt für Schritt.",
    connectHelp:
      "Schließen Sie es mit einem USB-Datenkabel an den Computer an und lassen Sie den Bildschirm entsperrt. Verwenden Sie nach Möglichkeit das Originalkabel: Manche Kabel laden nur.",
    readyIos:
      "Ihr iPhone vertraut diesem Computer bereits. Beim Start fragt es nach Ihrem Code; lassen Sie es danach bis zum Ende angeschlossen.",
    readyAndroid:
      "USB-Debugging ist bereits erlaubt. Lassen Sie das Smartphone bis zum Ende angeschlossen.",
    readyTitle: "Alles bereit",
    trustAndroid: "Erlauben Sie USB-Debugging",
    trustAndroidNow:
      "Bestätigen Sie den Hinweis auf dem Bildschirm Ihres Smartphones. Wir beginnen sofort.",
    usbDebugTitle: "USB-Debugging zulassen?",
    usbDebugBody: "Fingerabdruck des RSA-Schlüssels dieses Computers:",
    usbDebugAlways: "Von diesem Computer immer zulassen",
    usbDebugCancel: "Abbrechen",
    usbDebugAllow: "Zulassen",
    bannerReady: "Mit Ihrem Computer verbunden",
    bannerUnlock: "Zum Fortfahren entsperren",
    downloadAgain: "Erneut herunterladen",
    changeSystem: "Ändern",
    notFoundTitle: "Wir sehen Ihr Smartphone noch nicht",
    notFoundHelp:
      "Prüfen Sie, ob das Kabel Daten überträgt und der Bildschirm entsperrt ist. Aktivieren Sie unter Android auch USB-Debugging.",
    notFoundMessage: "Es wurde kein Smartphone gefunden.",
    searchAgain: "Erneut suchen",
    tryAgain: "Erneut versuchen",
    problemUnplugged: ["Kabel getrennt", "Zum Fortfahren erneut anschließen"],
    problemLocked: ["Smartphone gesperrt", "Zum Fortfahren entsperren"],
    problemTrust: [
      "Nicht autorisiert",
      "Hinweis auf dem Smartphone bestätigen",
    ],
    problemError: [
      "Etwas ist schiefgelaufen",
      "Siehe Meldung auf dem Computer",
    ],
    searchingHint:
      "Wir suchen Ihr Smartphone … Fragt es nach „USB-Debugging zulassen“ oder „Vertrauen“, bestätigen Sie das.",
    devTitle: "Entwickleroptionen",
    devMain: "Entwickleroptionen verwenden",
    devSection: "Debugging",
    devUsb: "USB-Debugging",
    devUsbHint: "Debugmodus bei USB-Verbindung",
    trustBody:
      "Deine Einstellungen und Daten sind von diesem Computer aus zugänglich, wenn er verbunden ist.",
    asideIos: "Tippen Sie auf „Vertrauen“ und geben Sie Ihren Code ein.",
    asideAndroid: "Aktivieren Sie „USB-Debugging“ in den Entwickleroptionen.",
    checkTitle: "Prüfen Sie",
    chkCable: "Ein USB-Datenkabel, kein reines Ladekabel",
    chkPort: "Direkt am Computer, ohne Adapter",
    chkUnlock: "Das Smartphone entsperrt",
    chkAwake: "Den Bildschirm an, bis die Kopie beginnt",
    chkApprove:
      "„Vertrauen“ auf dem iPhone oder USB-Debugging auf Android bestätigt",
    chkRetry: "Falls abgelehnt: Kabel trennen und wieder anschließen",
    appleDevicesNote: "Für ein iPhone zuerst {link} installieren.",
    chkAppleDevices: "Apple Devices installiert, für ein iPhone",
    usbmuxdNote: "Für ein iPhone zuerst usbmuxd installieren.",
    chkUsbmuxd: "usbmuxd installiert, für ein iPhone",
    viaUsb: "Per USB verbunden",
    deviceId: "Kennung",
    factPercent: "extrahiert",
    factCopied: "kopiert",
    factApps: "geprüfte Apps",
    factApp: "geprüfte App",
    factObserved: "Netzwerk beobachtet",
    factConnections: "geprüfte Verbindungen",
    factConnection: "geprüfte Verbindung",
    factChecks: "Prüfungen",
    factCheck: "Prüfung",
    factAnalyzed: "analysierte Verbindungen",
    factAnalyzedOne: "analysierte Verbindung",
    factSigned: "signierte Indikatoren",
    factFiles: "geprüfte Dateien",
    factFile: "geprüfte Datei",
    factElapsed: "vergangen",
    nextTitle: "Danach, ohne Ihren Computer zu verlassen",
    next: [
      "Schließen Sie das Smartphone per Kabel an und bestätigen Sie den Hinweis.",
      "Eine vorübergehende Kopie auf Ihrem Computer. Nichts verlässt ihn.",
      "Ihr Computer vergleicht sie mit Indikatoren bekannter Spyware.",
      "Ein klares Ergebnis, auf Wunsch als PDF. Die Kopie wird am Ende gelöscht.",
    ],
  },
  it: {
    optionsLabel: "Opzioni dell’analisi",
    optionNetwork: "Controlla anche le sue connessioni",
    optionNetworkIos:
      "Osserva il traffico dell’iPhone durante la copia, almeno 2 minuti.",
    optionNetworkAndroid:
      "Controlla le connessioni e quali app inviano dati in background. Nessuna attesa in più.",
    optionDeep: "Analisi approfondita",
    optionDeepHelp:
      "Controlla i registri di spegnimento e di sistema dell’iPhone. Aggiunge circa 10 minuti.",
    recommended: "Consigliato",
    aboutVersion: "Versione {v}",
    aboutBody: "Rilevamento di spyware per iPhone e Android",
    aboutReleased: "Pubblicata il {d}",
    scrollMore: "Vedi dettagli",
    pdfSaved: "Rapporto salvato",
    deepReadyHint: "Attivata. Puoi avviare l’analisi.",
    deepTrustHint: "Tocca «Autorizza» sull’iPhone e inserisci il codice.",
    pairingHint: "Connessione all’iPhone…",
    deepFailed:
      "Non è stato possibile attivare l’analisi approfondita. Selezionala di nuovo per riprovare.",
    optionDeepSteps:
      "Ti chiederemo di premere insieme tre tasti dell’iPhone. Potrai iniziare quando l’iPhone lo conferma.",
    cardExtracting: "Estrazione dei dati",
    cardExtracted: "Estrazione completata",
    cardDiagnostics: "In attesa della diagnosi",
    cardApps: "Controllo delle app",
    cardConnections: "Controllo delle connessioni",
    cardReport: "Preparazione del rapporto",
    cardLeft: "Mancano circa {t}",
    cardComparing: "Confronto degli indicatori",
    cardForensics: "Controllo del sistema",
    cardNetwork: "Analisi della rete",
    cardObserving: "Osservazione della rete",
    deepWaitTitle: "Avvia l’analisi approfondita",
    deepWaitHint:
      "Premi insieme i tre tasti indicati sull’iPhone e rilasciali appena senti la vibrazione. Non tenerli premuti: chiameresti i soccorsi.",
    deepUnlockHint:
      "Sblocca l’iPhone e lascia lo schermo acceso: bloccato non mostra se hai già premuto i tasti.",
    deepConfirmedTitle: "Analisi approfondita avviata",
    deepConfirmedHint: "L’iPhone sta preparando il registro. Inizia la copia.",
    deepSkip: "Continua senza analisi approfondita",
    closeNow: "Chiudi",
    welcomeTitle: "Benvenuto in Enigm Scan",
    welcomeBody:
      "Controlla se il tuo iPhone o Android ha spyware noti. I tuoi dati non lasciano mai questo computer e vengono cancellati alla chiusura dell’app.",
    welcomeAction: "Analizza il mio telefono",
    updateTitle: "Nuova versione di Enigm Scan",
    updateBody:
      "La versione {version} è uscita. Scarica la nuova dal sito ed elimina questa per analizzare con gli ultimi miglioramenti.",
    updateAction: "Scarica",
    openTitle: "Apri Enigm Scan",
    openMac: "Apri il file .dmg e fai doppio clic su Enigm Scan.",
    openWindows: "Estrai il file .zip e apri Enigm Scan.",
    openLinux: "Rendi eseguibile l’AppImage e aprila.",
    openAfter: "Una volta aperta, l’app ti guida passo dopo passo.",
    connectHelp:
      "Collegalo al computer con un cavo USB dati e lascia lo schermo sbloccato. Se puoi, usa il cavo originale: alcuni cavi servono solo a caricare.",
    readyIos:
      "L’iPhone ha già autorizzato questo computer. All’avvio ti chiederà il codice; poi lascialo collegato fino alla fine.",
    readyAndroid:
      "Il debug USB è già consentito. Lascia il telefono collegato fino alla fine.",
    readyTitle: "Tutto pronto",
    trustAndroid: "Consenti il debug USB",
    trustAndroidNow:
      "Accetta l’avviso sullo schermo del telefono. Iniziamo subito.",
    usbDebugTitle: "Consentire il debug USB?",
    usbDebugBody: "Impronta digitale della chiave RSA del computer:",
    usbDebugAlways: "Consenti sempre da questo computer",
    usbDebugCancel: "Annulla",
    usbDebugAllow: "Consenti",
    bannerReady: "Collegato al computer",
    bannerUnlock: "Sbloccalo per continuare",
    downloadAgain: "Scarica di nuovo",
    changeSystem: "Cambia",
    notFoundTitle: "Non vediamo ancora il tuo telefono",
    notFoundHelp:
      "Controlla che il cavo trasmetta dati e che lo schermo sia sbloccato. Su Android, attiva anche il debug USB.",
    notFoundMessage: "Non è stato trovato nessun telefono.",
    searchAgain: "Cerca di nuovo",
    tryAgain: "Riprova",
    problemUnplugged: ["Cavo scollegato", "Ricollegalo per continuare"],
    problemLocked: ["Telefono bloccato", "Sbloccalo per continuare"],
    problemTrust: ["Non autorizzato", "Accetta l’avviso sul telefono"],
    problemError: [
      "Qualcosa non ha funzionato",
      "Leggi il messaggio sul computer",
    ],
    searchingHint:
      "Cerchiamo il telefono… Se chiede «Consentire il debug USB» o «Autorizza», accetta.",
    devTitle: "Opzioni sviluppatore",
    devMain: "Usa Opzioni sviluppatore",
    devSection: "Debug",
    devUsb: "Debug USB",
    devUsbHint: "Modalità debug quando è connesso tramite USB",
    trustBody:
      "Le impostazioni e i dati saranno accessibili da questo computer quando è collegato.",
    asideIos: "Tocca «Autorizza» e inserisci il codice.",
    asideAndroid: "Attiva «Debug USB» in Opzioni sviluppatore.",
    checkTitle: "Controlla",
    chkCable: "Un cavo USB dati, non solo di ricarica",
    chkPort: "Collegato direttamente al computer, senza adattatori",
    chkUnlock: "Il telefono sbloccato",
    chkAwake: "Lo schermo acceso finché non inizia la copia",
    chkApprove: "«Autorizza» su iPhone o il debug USB su Android, accettati",
    chkRetry: "Se hai rifiutato, scollega e ricollega il cavo",
    appleDevicesNote: "Per un iPhone, installa prima {link}.",
    chkAppleDevices: "Apple Devices installato, per un iPhone",
    usbmuxdNote: "Per un iPhone, installa prima usbmuxd.",
    chkUsbmuxd: "usbmuxd installato, per un iPhone",
    viaUsb: "Collegato via USB",
    deviceId: "Identificativo",
    factPercent: "estratto",
    factCopied: "copiati",
    factApps: "app controllate",
    factApp: "app controllata",
    factObserved: "rete osservata",
    factConnections: "connessioni controllate",
    factConnection: "connessione controllata",
    factChecks: "controlli",
    factCheck: "controllo",
    factAnalyzed: "connessioni analizzate",
    factAnalyzedOne: "connessione analizzata",
    factSigned: "indicatori firmati",
    factFiles: "file controllati",
    factFile: "file controllato",
    factElapsed: "trascorso",
    nextTitle: "Poi, senza lasciare il tuo computer",
    next: [
      "Collega il telefono con un cavo e accetta l’avviso.",
      "Una copia temporanea sul tuo computer. Nulla ne esce.",
      "Il computer la confronta con indicatori di spyware noti.",
      "Un risultato chiaro, in PDF se vuoi. La copia viene cancellata alla fine.",
    ],
  },
  pt: {
    optionsLabel: "Opções da análise",
    optionNetwork: "Verificar também as ligações",
    optionNetworkIos:
      "Observa o tráfego do iPhone enquanto copia, pelo menos 2 minutos.",
    optionNetworkAndroid:
      "Verifica as ligações e que apps enviam dados em segundo plano. Sem espera adicional.",
    optionDeep: "Análise profunda",
    optionDeepHelp:
      "Revê os registos de encerramento e do sistema do iPhone. Acrescenta cerca de 10 minutos.",
    recommended: "Recomendado",
    aboutVersion: "Versão {v}",
    aboutBody: "Deteção de spyware para iPhone e Android",
    aboutReleased: "Publicada a {d}",
    scrollMore: "Ver detalhes",
    pdfSaved: "Relatório guardado",
    deepReadyHint: "Ativada. Já pode iniciar a análise.",
    deepTrustHint: "Toque em «Confiar» no iPhone e introduza o código.",
    pairingHint: "A ligar ao iPhone…",
    deepFailed:
      "Não foi possível ativar a análise profunda. Marque-a de novo para tentar outra vez.",
    optionDeepSteps:
      "Vamos pedir-lhe que prima ao mesmo tempo três botões do iPhone. Pode começar quando o iPhone o confirmar.",
    cardExtracting: "A extrair dados",
    cardExtracted: "Extração concluída",
    cardDiagnostics: "À espera do diagnóstico",
    cardApps: "A rever apps",
    cardConnections: "A rever ligações",
    cardReport: "A preparar o relatório",
    cardLeft: "Faltam cerca de {t}",
    cardComparing: "A comparar indicadores",
    cardForensics: "A rever o sistema",
    cardNetwork: "A analisar a rede",
    cardObserving: "A observar a rede",
    deepWaitTitle: "Ative a análise profunda",
    deepWaitHint:
      "Prima ao mesmo tempo os três botões assinalados no iPhone e solte-os quando sentir a vibração. Não os mantenha premidos: ligaria para a emergência.",
    deepUnlockHint:
      "Desbloqueie o iPhone e mantenha o ecrã ligado: bloqueado não mostra se já premiu os botões.",
    deepConfirmedTitle: "Análise profunda ativada",
    deepConfirmedHint:
      "O iPhone está a preparar o registo. A cópia vai começar.",
    deepSkip: "Continuar sem análise profunda",
    closeNow: "Fechar",
    welcomeTitle: "Bem-vindo ao Enigm Scan",
    welcomeBody:
      "Verifica se o seu iPhone ou Android tem spyware conhecido. Os seus dados nunca saem deste computador e são apagados ao fechar a app.",
    welcomeAction: "Analisar o meu telemóvel",
    updateTitle: "Há uma nova versão do Enigm Scan",
    updateBody:
      "A versão {version} já está disponível. Transfira a nova a partir do site e elimine esta para analisar com as últimas melhorias.",
    updateAction: "Transferir",
    openTitle: "Abra o Enigm Scan",
    openMac: "Abra o ficheiro .dmg e faça duplo clique em Enigm Scan.",
    openWindows: "Descomprima o ficheiro .zip e abra o Enigm Scan.",
    openLinux: "Dê permissão de execução ao AppImage e abra-o.",
    openAfter: "Depois de aberta, a app guia-o passo a passo.",
    connectHelp:
      "Ligue-o ao computador com um cabo USB de dados e mantenha o ecrã desbloqueado. Se puder, use o cabo original: alguns cabos só carregam.",
    readyIos:
      "O iPhone já confia neste computador. Ao começar, pede-lhe o código; depois, deixe-o ligado até ao fim.",
    readyAndroid:
      "A depuração USB já está permitida. Deixe o telemóvel ligado até ao fim.",
    readyTitle: "Tudo pronto",
    trustAndroid: "Permita a depuração USB",
    trustAndroidNow:
      "Aceite o aviso no ecrã do telemóvel. Começamos de imediato.",
    usbDebugTitle: "Permitir depuração USB?",
    usbDebugBody: "Impressão digital da chave RSA do computador:",
    usbDebugAlways: "Permitir sempre a partir deste computador",
    usbDebugCancel: "Cancelar",
    usbDebugAllow: "Permitir",
    bannerReady: "Ligado ao seu computador",
    bannerUnlock: "Desbloqueie-o para continuar",
    downloadAgain: "Descarregar novamente",
    changeSystem: "Alterar",
    notFoundTitle: "Ainda não vemos o seu telemóvel",
    notFoundHelp:
      "Confirme que o cabo transmite dados e que o ecrã está desbloqueado. No Android, ative também a depuração USB.",
    notFoundMessage: "Não foi encontrado nenhum telemóvel.",
    searchAgain: "Procurar novamente",
    tryAgain: "Tentar novamente",
    problemUnplugged: ["Cabo desligado", "Volte a ligá-lo para continuar"],
    problemLocked: ["Telemóvel bloqueado", "Desbloqueie-o para continuar"],
    problemTrust: ["Sem autorização", "Aceite o aviso no telemóvel"],
    problemError: ["Algo correu mal", "Veja a mensagem no computador"],
    searchingHint:
      "A procurar o seu telemóvel… Se o telemóvel pedir «Permitir depuração USB» ou «Confiar», aceite.",
    devTitle: "Opções de programador",
    devMain: "Utilizar opções de programador",
    devSection: "Depuração",
    devUsb: "Depuração USB",
    devUsbHint: "Modo de depuração quando o USB está ligado",
    trustBody:
      "As suas definições e dados ficarão acessíveis a partir deste computador quando estiver ligado.",
    asideIos: "Toque em «Confiar» e introduza o código.",
    asideAndroid: "Ative «Depuração USB» nas opções de programador.",
    checkTitle: "Verifique",
    chkCable: "Um cabo USB de dados, não só de carga",
    chkPort: "Ligado diretamente ao computador, sem adaptadores",
    chkUnlock: "O telemóvel desbloqueado",
    chkAwake: "O ecrã ligado até a cópia começar",
    chkApprove: "«Confiar» no iPhone ou a depuração USB no Android, aceites",
    chkRetry: "Se recusou, desligue e volte a ligar o cabo",
    appleDevicesNote: "Para um iPhone, instale primeiro o {link}.",
    chkAppleDevices: "Apple Devices instalado, para um iPhone",
    usbmuxdNote: "Para um iPhone, instale primeiro o usbmuxd.",
    chkUsbmuxd: "usbmuxd instalado, para um iPhone",
    viaUsb: "Ligado por USB",
    deviceId: "Identificador",
    factPercent: "extraído",
    factCopied: "copiados",
    factApps: "apps verificadas",
    factApp: "app verificada",
    factObserved: "rede observada",
    factConnections: "ligações verificadas",
    factConnection: "ligação verificada",
    factChecks: "verificações",
    factCheck: "verificação",
    factAnalyzed: "ligações analisadas",
    factAnalyzedOne: "ligação analisada",
    factSigned: "indicadores assinados",
    factFiles: "ficheiros verificados",
    factFile: "ficheiro verificado",
    factElapsed: "decorrido",
    nextTitle: "Depois, sem sair do seu computador",
    next: [
      "Ligue o telemóvel com um cabo e aceite o aviso.",
      "Uma cópia temporária no seu computador. Nada sai dele.",
      "O computador compara-a com indicadores de spyware conhecido.",
      "Um resultado claro, em PDF se quiser. A cópia é apagada no fim.",
    ],
  },
};
