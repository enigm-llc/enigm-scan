import type { Language } from "./i18n";
import { GAP_PATTERNS } from "./native-gaps";
import { MVT_PATTERNS } from "./native-mvt";

/**
 * Texts written by the behaviour, link, profile and iPhone diagnostics
 * engines (agent/core behavior.rs, links.rs, extractions.rs and
 * ios_diagnostics.rs). Kept apart from native.ts, which they extend.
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

/** Whole sentences: recommendations and limitations. Groups are kept as-is. */
export const EXTRA_TEXTS: Array<[RegExp, T]> = [
  [
    /^If you do not recognise this program, keep the report and ask an expert to review the phone before resetting or updating it/,
    t(
      "Si no reconoces este programa, conserva el informe y pide a un experto que revise el móvil antes de restablecerlo o actualizarlo, porque eso borraría los rastros que busca.",
      "If you do not recognise this program, keep the report and ask an expert to review the phone before resetting or updating it, which would erase the traces they look for.",
      "Si vous ne reconnaissez pas ce programme, conservez le rapport et faites examiner le téléphone par un expert avant de le réinitialiser ou de le mettre à jour, ce qui effacerait les traces qu’il recherche.",
      "Wenn Sie dieses Programm nicht kennen, bewahren Sie den Bericht auf und lassen Sie das Telefon von einer Fachperson prüfen, bevor Sie es zurücksetzen oder aktualisieren, denn das würde die Spuren löschen, nach denen sie sucht.",
      "Se non riconosci questo programma, conserva il rapporto e fai controllare il telefono da un esperto prima di ripristinarlo o aggiornarlo, perché cancellerebbe le tracce che cerca.",
      "Se não reconhece este programa, guarde o relatório e peça a um especialista que reveja o telemóvel antes de o repor ou atualizar, porque isso apagaria os rastos que procura.",
    ),
  ],
  [
    /^This check reads the sysdiagnose, which the deep check creates; this scan did not include it\.$/,
    t(
      "Esta comprobación lee el sysdiagnose, que crea el análisis profundo; este análisis no lo incluyó.",
      "This check reads the sysdiagnose, which the deep check creates; this scan did not include it.",
      "Cette vérification lit le sysdiagnose, que crée l’analyse approfondie ; cette analyse ne l’a pas inclus.",
      "Diese Prüfung liest die Sysdiagnose, die die Tiefenprüfung erstellt; diese Analyse hat sie nicht einbezogen.",
      "Questo controllo legge il sysdiagnose, creato dall’analisi approfondita; questa analisi non lo ha incluso.",
      "Esta verificação lê o sysdiagnose, que a análise profunda cria; esta análise não o incluiu.",
    ),
  ],
  [
    /^The sysdiagnose this check reads could not be read\.$/,
    t(
      "No se pudo leer el sysdiagnose que necesita esta comprobación.",
      "The sysdiagnose this check reads could not be read.",
      "Le sysdiagnose dont cette vérification a besoin n’a pas pu être lu.",
      "Die Sysdiagnose, die diese Prüfung braucht, konnte nicht gelesen werden.",
      "Non è stato possibile leggere il sysdiagnose di cui questo controllo ha bisogno.",
      "Não foi possível ler o sysdiagnose de que esta verificação precisa.",
    ),
  ],
  [
    /^The sysdiagnose did not hold what this check reads\.$/,
    t(
      "El sysdiagnose no contenía lo que lee esta comprobación.",
      "The sysdiagnose did not hold what this check reads.",
      "Le sysdiagnose ne contenait pas ce que lit cette vérification.",
      "Die Sysdiagnose enthielt nicht, was diese Prüfung liest.",
      "Il sysdiagnose non conteneva ciò che legge questo controllo.",
      "O sysdiagnose não continha o que esta verificação lê.",
    ),
  ],
  [
    /^If you did not install this app or agree to be monitored, someone may be following your location or messages/,
    t(
      "Si no instalaste esta app ni aceptaste que te supervisen, alguien podría estar siguiendo tu ubicación o tus mensajes: pide ayuda a una organización de apoyo antes de eliminarla.",
      "If you did not install this app or agree to be monitored, someone may be following your location or messages: seek help from a support organisation before removing it.",
      "Si vous n’avez pas installé cette application ni accepté d’être surveillé·e, quelqu’un pourrait suivre votre position ou vos messages : demandez de l’aide à une organisation de soutien avant de la supprimer.",
      "Wenn Sie diese App nicht installiert und keiner Überwachung zugestimmt haben, könnte jemand Ihren Standort oder Ihre Nachrichten verfolgen: Holen Sie sich Hilfe bei einer Hilfsorganisation, bevor Sie sie entfernen.",
      "Se non hai installato questa app né accettato di essere monitorato o monitorata, qualcuno potrebbe seguire la tua posizione o i tuoi messaggi: chiedi aiuto a un’organizzazione di supporto prima di rimuoverla.",
      "Se não instalou esta app nem aceitou ser monitorizado ou monitorizada, alguém pode estar a seguir a sua localização ou as suas mensagens: peça ajuda a uma organização de apoio antes de a remover.",
    ),
  ],
  [
    /^A private DNS server sees every address the phone looks up and can redirect it/,
    t(
      "Un servidor DNS privado ve cada dirección que consulta el móvil y puede redirigirla. Un servidor que imita una marca conocida no es una elección normal.",
      "A private DNS server sees every address the phone looks up and can redirect it. A server imitating a known brand is not a normal choice.",
      "Un serveur DNS privé voit chaque adresse que le téléphone consulte et peut la rediriger. Un serveur qui imite une marque connue n’est pas un choix normal.",
      "Ein privater DNS-Server sieht jede Adresse, die das Telefon abfragt, und kann sie umleiten. Ein Server, der eine bekannte Marke nachahmt, ist keine normale Wahl.",
      "Un server DNS privato vede ogni indirizzo che il telefono cerca e può reindirizzarlo. Un server che imita un marchio noto non è una scelta normale.",
      "Um servidor DNS privado vê cada endereço que o telemóvel consulta e pode redirecioná-lo. Um servidor que imita uma marca conhecida não é uma escolha normal.",
    ),
  ],
  [
    /^If you did not set it, switch Private DNS to automatic and have the phone reviewed by an expert/,
    t(
      "Si no lo configuraste tú, pon el DNS privado en automático y pide a un experto que revise el móvil.",
      "If you did not set it, switch Private DNS to automatic and have the phone reviewed by an expert.",
      "Si vous ne l’avez pas configuré, mettez le DNS privé en automatique et faites examiner le téléphone par un expert.",
      "Wenn Sie ihn nicht eingerichtet haben, stellen Sie das private DNS auf automatisch und lassen Sie das Telefon von einer Fachperson prüfen.",
      "Se non l’hai impostato tu, metti il DNS privato su automatico e fai controllare il telefono da un esperto.",
      "Se não o configurou, mude o DNS privado para automático e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Review point: the browser kept a visit to the website of a stalkerware or monitoring product/,
    t(
      "Punto a revisar: el navegador guardó una visita a la web de un producto de stalkerware o de vigilancia. Visitar una web no instala nada; también puede ser alguien que se informaba sobre estos productos.",
      "Review point: the browser kept a visit to the website of a stalkerware or monitoring product. Visiting a website installs nothing; it can also be someone researching such products.",
      "Point à vérifier : le navigateur a gardé une visite du site d’un produit de stalkerware ou de surveillance. Visiter un site n’installe rien ; ce peut aussi être quelqu’un qui se renseignait sur ces produits.",
      "Zu prüfender Punkt: Der Browser hat einen Besuch der Website eines Stalkerware- oder Überwachungsprodukts gespeichert. Der Besuch einer Website installiert nichts; es kann auch jemand gewesen sein, der sich über solche Produkte informiert hat.",
      "Punto da verificare: il browser ha conservato una visita al sito di un prodotto di stalkerware o di sorveglianza. Visitare un sito non installa nulla; può anche essere qualcuno che si informava su questi prodotti.",
      "Ponto a rever: o navegador guardou uma visita ao site de um produto de stalkerware ou de vigilância. Visitar um site não instala nada; também pode ser alguém que se informava sobre estes produtos.",
    ),
  ],
  [
    /^If you did not visit this site, someone else with access to the phone may have/,
    t(
      "Si no visitaste esta web, puede haberlo hecho otra persona con acceso al móvil. Revisa las apps instaladas y las cuentas abiertas, y pide ayuda a una organización de apoyo si te sientes vigilada o vigilado.",
      "If you did not visit this site, someone else with access to the phone may have. Check the apps installed and the accounts signed in, and ask a support organisation for help if you feel watched.",
      "Si vous n’avez pas visité ce site, une autre personne ayant accès au téléphone a pu le faire. Vérifiez les applications installées et les comptes connectés, et demandez de l’aide à une organisation de soutien si vous vous sentez surveillé·e.",
      "Wenn Sie diese Website nicht besucht haben, kann es eine andere Person mit Zugang zum Telefon gewesen sein. Prüfen Sie die installierten Apps und die angemeldeten Konten und wenden Sie sich an eine Hilfsorganisation, wenn Sie sich überwacht fühlen.",
      "Se non hai visitato questo sito, potrebbe averlo fatto un’altra persona con accesso al telefono. Controlla le app installate e gli account collegati, e chiedi aiuto a un’organizzazione di supporto se ti senti sorvegliato o sorvegliata.",
      "Se não visitou este site, outra pessoa com acesso ao telemóvel pode tê-lo feito. Verifique as apps instaladas e as contas abertas, e peça ajuda a uma organização de apoio se se sentir vigiado ou vigiada.",
    ),
  ],
  [
    /^Review point: this app came with the phone's system, and only its name matches published spyware/,
    t(
      "Punto a revisar: esta app venía con el sistema del móvil y solo su nombre coincide con un spyware publicado. El spyware se pone nombres de componentes del sistema; un firmware falsificado también puede traer spyware preinstalado.",
      "Review point: this app came with the phone’s system, and only its name matches published spyware. Spyware names itself after system components; counterfeit firmware can also ship spyware preinstalled.",
      "Point à vérifier : cette application est fournie avec le système du téléphone, et seul son nom correspond à un logiciel espion publié. Les logiciels espions prennent le nom de composants du système ; un firmware contrefait peut aussi en contenir un préinstallé.",
      "Zu prüfender Punkt: Diese App kam mit dem System des Telefons, und nur ihr Name stimmt mit veröffentlichter Spyware überein. Spyware benennt sich nach Systemkomponenten; gefälschte Firmware kann Spyware auch vorinstalliert enthalten.",
      "Punto da verificare: questa app era inclusa nel sistema del telefono e solo il suo nome corrisponde a uno spyware pubblicato. Lo spyware prende il nome di componenti di sistema; anche un firmware contraffatto può includere spyware preinstallato.",
      "Ponto a rever: esta app veio com o sistema do telemóvel e só o seu nome coincide com um spyware publicado. O spyware usa nomes de componentes do sistema; um firmware falsificado também pode trazer spyware pré-instalado.",
    ),
  ],
  [
    /^Check in Settings > Apps whether this app belongs to the phone's maker/,
    t(
      "Comprueba en Ajustes > Aplicaciones si esta app es del fabricante del móvil. Si compraste el móvil de segunda mano o a un vendedor desconocido, pide a un experto que lo revise.",
      "Check in Settings > Apps whether this app belongs to the phone’s maker. If the phone was bought second-hand or from an unknown seller, have it reviewed by an expert.",
      "Vérifiez dans Paramètres > Applications si cette application appartient au fabricant du téléphone. Si le téléphone a été acheté d’occasion ou à un vendeur inconnu, faites-le examiner par un expert.",
      "Prüfen Sie unter Einstellungen > Apps, ob diese App vom Hersteller des Telefons stammt. Wurde das Telefon gebraucht oder bei einem unbekannten Verkäufer gekauft, lassen Sie es von einer Fachperson prüfen.",
      "Controlla in Impostazioni > App se questa app appartiene al produttore del telefono. Se il telefono è stato comprato usato o da un venditore sconosciuto, fallo controllare da un esperto.",
      "Verifique em Definições > Apps se esta app pertence ao fabricante do telemóvel. Se o telemóvel foi comprado em segunda mão ou a um vendedor desconhecido, peça a um especialista que o reveja.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this program\. iOS places only Apple's signed services in this folder/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este programa. iOS solo coloca en esta carpeta servicios firmados de Apple; el spyware ya se ha escondido en ella.",
      "Behavioural detection: no published indicator names this program. iOS places only Apple’s signed services in this folder; spyware has hidden in it before.",
      "Détection comportementale : aucun indicateur publié ne nomme ce programme. iOS ne place dans ce dossier que des services signés par Apple ; des logiciels espions s’y sont déjà cachés.",
      "Verhaltensbasierte Erkennung: Kein veröffentlichter Indikator nennt dieses Programm. iOS legt in diesem Ordner nur signierte Dienste von Apple ab; Spyware hat sich schon darin versteckt.",
      "Rilevamento comportamentale: nessun indicatore pubblicato nomina questo programma. iOS mette in questa cartella solo servizi firmati da Apple; lo spyware vi si è già nascosto.",
      "Deteção comportamental: nenhum indicador publicado nomeia este programa. O iOS só coloca nesta pasta serviços assinados pela Apple; o spyware já se escondeu nela.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names these files\. Only the USB debugging shell writes/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra estos archivos. En esta carpeta solo escribe la shell de la depuración USB; el cargador de Predator trabajaba como root en /data/local/tmp/wd, y las herramientas forenses de desbloqueo copian ahí sus programas.",
      "Behavioural detection: no published indicator names these files. Only the USB debugging shell writes in this folder; Predator’s loader worked as root in /data/local/tmp/wd, and forensic unlocking tools copy their programs there.",
      "Détection comportementale : aucun indicateur publié ne cite ces fichiers. Seul le shell du débogage USB écrit dans ce dossier ; le chargeur de Predator travaillait en root dans /data/local/tmp/wd, et les outils forensiques de déverrouillage y copient leurs programmes.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diese Dateien. In diesen Ordner schreibt nur die Shell des USB-Debuggings; der Loader von Predator arbeitete als Root in /data/local/tmp/wd, und forensische Entsperrwerkzeuge kopieren ihre Programme dorthin.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questi file. In questa cartella scrive solo la shell del debug USB; il loader di Predator lavorava come root in /data/local/tmp/wd, e gli strumenti forensi di sblocco vi copiano i loro programmi.",
      "Deteção por comportamento: nenhum indicador publicado nomeia estes ficheiros. Nesta pasta só escreve a shell da depuração USB; o carregador do Predator trabalhava como root em /data/local/tmp/wd, e as ferramentas forenses de desbloqueio copiam para lá os seus programas.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this app\. Android lists every installed app/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra esta app. Android muestra todas las apps instaladas; el spyware que controla el sistema, como Predator, se quita de esa lista pero no de los registros del propio sistema.",
      "Behavioural detection: no published indicator names this app. Android lists every installed app; spyware that controls the system, such as Predator, removes itself from that list but not from the system’s own records.",
      "Détection comportementale : aucun indicateur publié ne cite cette application. Android liste toutes les applications installées ; un logiciel espion qui contrôle le système, comme Predator, se retire de cette liste mais pas des registres du système lui-même.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diese App. Android listet jede installierte App; Spyware, die das System kontrolliert, wie Predator, entfernt sich aus dieser Liste, aber nicht aus den eigenen Aufzeichnungen des Systems.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questa app. Android elenca tutte le app installate; lo spyware che controlla il sistema, come Predator, si toglie da quell’elenco ma non dai registri del sistema stesso.",
      "Deteção por comportamento: nenhum indicador publicado nomeia esta app. O Android lista todas as apps instaladas; o spyware que controla o sistema, como o Predator, retira-se dessa lista mas não dos registos do próprio sistema.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this file\. Messages attachments are never packed/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este archivo. Las apps de Apple nunca empaquetan así los adjuntos de Mensajes; FORCEDENTRY envió PDF con nombre de imagen GIF y BLASTPASS pases de Wallet con imágenes WebP, para que iOS los leyera con un decodificador vulnerable.",
      "Behavioural detection: no published indicator names this file. Apple’s apps never pack Messages attachments this way; FORCEDENTRY sent PDF files named as GIF images and BLASTPASS sent Wallet passes holding WebP images, so that iOS read them with a vulnerable decoder.",
      "Détection comportementale : aucun indicateur publié ne cite ce fichier. Les apps d’Apple n’emballent jamais ainsi les pièces jointes de Messages ; FORCEDENTRY envoyait des PDF nommés comme des images GIF et BLASTPASS des cartes Wallet contenant des images WebP, pour qu’iOS les lise avec un décodeur vulnérable.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diese Datei. Apples Apps verpacken Anhänge in Nachrichten nie so; FORCEDENTRY schickte PDF-Dateien mit GIF-Namen und BLASTPASS Wallet-Pässe mit WebP-Bildern, damit iOS sie mit einem verwundbaren Decoder las.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo file. Le app di Apple non confezionano mai così gli allegati di Messaggi; FORCEDENTRY inviava PDF con nome di immagine GIF e BLASTPASS pass di Wallet con immagini WebP, perché iOS li leggesse con un decoder vulnerabile.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este ficheiro. As apps da Apple nunca empacotam assim os anexos de Mensagens; o FORCEDENTRY enviou PDF com nome de imagem GIF e o BLASTPASS passes da Wallet com imagens WebP, para que o iOS os lesse com um descodificador vulnerável.",
    ),
  ],
  [
    /^Review point: Pegasus named its programs like iOS's own with a letter changed/,
    t(
      "Punto a revisar: Pegasus llamaba a sus programas como los de iOS con una letra cambiada, y Operation Triangulation se ejecutaba como BackupAgent, un programa que iOS ya no tiene. Un programa de una versión antigua de iOS también puede llamarse parecido a uno actual.",
      "Point to review: Pegasus named its programs like iOS’s own with a letter changed, and Operation Triangulation ran as BackupAgent, a program iOS no longer has. A program of an older iOS version can also be named like a current one.",
      "Point à vérifier : Pegasus nommait ses programmes comme ceux d’iOS avec une lettre changée, et Operation Triangulation tournait sous le nom de BackupAgent, un programme qu’iOS n’a plus. Un programme d’une ancienne version d’iOS peut aussi porter un nom proche d’un programme actuel.",
      "Zu prüfender Punkt: Pegasus benannte seine Programme wie die von iOS mit einem geänderten Buchstaben, und Operation Triangulation lief als BackupAgent, ein Programm, das iOS nicht mehr hat. Auch ein Programm einer älteren iOS-Version kann ähnlich wie ein aktuelles heißen.",
      "Punto da verificare: Pegasus chiamava i suoi programmi come quelli di iOS con una lettera cambiata, e Operation Triangulation girava come BackupAgent, un programma che iOS non ha più. Anche un programma di una versione precedente di iOS può avere un nome simile a uno attuale.",
      "Ponto a rever: o Pegasus dava aos seus programas nomes como os do iOS com uma letra trocada, e a Operation Triangulation executava-se como BackupAgent, um programa que o iOS já não tem. Um programa de uma versão antiga do iOS também pode ter um nome parecido com um atual.",
    ),
  ],
  [
    /^Review point: some people turn these off themselves\. Spyware installed with the phone in hand/,
    t(
      "Punto a revisar: algunas personas las desactivan ellas mismas. El spyware que se instala con el móvil en la mano suele empezar así: quienes instalaron NoviSpy desactivaron Play Protect por USB, y Morpheus desactiva las apps de seguridad.",
      "Point to review: some people turn these off themselves. Spyware installed with the phone in hand often starts so: NoviSpy’s installers turned Play Protect off over USB, and Morpheus turns security apps off.",
      "Point à vérifier : certaines personnes les désactivent elles-mêmes. Un logiciel espion installé avec le téléphone en main commence souvent ainsi : ceux qui ont installé NoviSpy ont désactivé Play Protect par USB, et Morpheus désactive les applications de sécurité.",
      "Zu prüfender Punkt: Manche schalten sie selbst aus. Spyware, die mit dem Gerät in der Hand installiert wird, beginnt oft so: Wer NoviSpy installierte, schaltete Play Protect über USB aus, und Morpheus schaltet Sicherheits-Apps aus.",
      "Punto da verificare: alcune persone le disattivano da sole. Lo spyware installato con il telefono in mano spesso comincia così: chi ha installato NoviSpy ha disattivato Play Protect via USB, e Morpheus disattiva le app di sicurezza.",
      "Ponto a rever: algumas pessoas desativam-nas elas próprias. O spyware instalado com o telemóvel na mão costuma começar assim: quem instalou o NoviSpy desativou o Play Protect por USB, e o Morpheus desativa as apps de segurança.",
    ),
  ],
  [
    /^Review point: zero-click attacks delete the message that carried them/,
    t(
      "Punto a revisar: los ataques sin clic borran el mensaje que los trajo, lo que vacía estas carpetas segundos después de que falle el servicio que lo leyó (NICKNAME) o antes de que su programa use la red (Operation Triangulation). Borrar una conversación también las vacía.",
      "Point to review: zero-click attacks delete the message that carried them, which empties these folders seconds after the service that read it crashed (NICKNAME) or before their program used the network (Operation Triangulation). Deleting a conversation also empties them.",
      "Point à vérifier : les attaques sans clic suppriment le message qui les a apportées, ce qui vide ces dossiers quelques secondes après le plantage du service qui l’a lu (NICKNAME) ou avant que leur programme utilise le réseau (Operation Triangulation). Supprimer une conversation les vide aussi.",
      "Zu prüfender Punkt: Zero-Click-Angriffe löschen die Nachricht, die sie gebracht hat, was diese Ordner Sekunden nach dem Absturz des Dienstes leert, der sie gelesen hat (NICKNAME), oder bevor ihr Programm das Netz nutzt (Operation Triangulation). Auch das Löschen einer Unterhaltung leert sie.",
      "Punto da verificare: gli attacchi zero-click cancellano il messaggio che li ha portati, il che svuota queste cartelle pochi secondi dopo l’arresto del servizio che l’ha letto (NICKNAME) o prima che il loro programma usi la rete (Operation Triangulation). Anche eliminare una conversazione le svuota.",
      "Ponto a rever: os ataques sem clique apagam a mensagem que os trouxe, o que esvazia estas pastas segundos depois de falhar o serviço que a leu (NICKNAME) ou antes de o seu programa usar a rede (Operation Triangulation). Apagar uma conversa também as esvazia.",
    ),
  ],
  [
    /^Do not delete the message or reset the phone yet/,
    t(
      "No borres el mensaje ni restablezcas el móvil todavía: conserva el informe y contacta con un especialista en respuesta a incidentes o una organización de apoyo a personas vigiladas. El Modo de Aislamiento bloquea estos adjuntos.",
      "Do not delete the message or reset the phone yet: keep the report and contact an incident responder or an organisation that supports people under surveillance. Lockdown Mode blocks such attachments.",
      "Ne supprimez pas le message et ne réinitialisez pas le téléphone pour l’instant : conservez le rapport et contactez un spécialiste de la réponse aux incidents ou une association d’aide aux personnes surveillées. Le mode Isolement bloque ces pièces jointes.",
      "Löschen Sie die Nachricht nicht und setzen Sie das Gerät noch nicht zurück: Bewahren Sie den Bericht auf und wenden Sie sich an Fachleute für Vorfallsreaktion oder eine Hilfsorganisation für Überwachte. Der Blockierungsmodus blockiert solche Anhänge.",
      "Non eliminare il messaggio né ripristinare ancora il telefono: conserva il rapporto e contatta uno specialista di risposta agli incidenti o un’organizzazione di supporto alle persone sorvegliate. La modalità di isolamento blocca questi allegati.",
      "Não apague a mensagem nem reponha o telemóvel ainda: guarde o relatório e contacte um especialista em resposta a incidentes ou uma organização de apoio a pessoas vigiadas. O Modo de Bloqueio bloqueia estes anexos.",
    ),
  ],
  [
    /^If you did not delete messages then, keep the phone as it is/,
    t(
      "Si no borraste mensajes en ese momento, deja el móvil como está, conserva el informe y pide a un experto que lo revise. El Modo de Aislamiento bloquea la mayoría de los adjuntos que usan estos ataques.",
      "If you did not delete messages then, keep the phone as it is, keep the report and ask an expert to review it. Lockdown Mode blocks most attachments such attacks use.",
      "Si vous n’avez pas supprimé de messages à ce moment-là, laissez le téléphone tel quel, conservez le rapport et faites-le examiner par un expert. Le mode Isolement bloque la plupart des pièces jointes utilisées par ces attaques.",
      "Wenn Sie damals keine Nachrichten gelöscht haben, lassen Sie das Gerät, wie es ist, bewahren Sie den Bericht auf und lassen Sie es prüfen. Der Blockierungsmodus blockiert die meisten Anhänge, die solche Angriffe nutzen.",
      "Se in quel momento non hai eliminato messaggi, lascia il telefono com’è, conserva il rapporto e fallo esaminare da un esperto. La modalità di isolamento blocca la maggior parte degli allegati usati da questi attacchi.",
      "Se não apagou mensagens nesse momento, deixe o telemóvel como está, guarde o relatório e peça a um especialista que o reveja. O Modo de Bloqueio bloqueia a maioria dos anexos que estes ataques usam.",
    ),
  ],
  [
    /^If you did not turn these off yourself, turn them back on in Settings/,
    t(
      "Si no las desactivaste tú, vuelve a activarlas en Ajustes, revisa las apps instaladas hace poco y pide a un experto que revise el móvil.",
      "If you did not turn these off yourself, turn them back on in Settings, check the apps installed recently and ask an expert to review the phone.",
      "Si vous ne les avez pas désactivées vous-même, réactivez-les dans les Paramètres, vérifiez les applications installées récemment et faites examiner le téléphone par un expert.",
      "Wenn Sie sie nicht selbst ausgeschaltet haben, schalten Sie sie in den Einstellungen wieder ein, prüfen Sie die zuletzt installierten Apps und lassen Sie das Gerät prüfen.",
      "Se non le hai disattivate tu, riattivale nelle Impostazioni, controlla le app installate di recente e fai esaminare il telefono da un esperto.",
      "Se não as desativou, volte a ativá-las nas Definições, verifique as apps instaladas recentemente e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this process\. iOS stops any process whose code/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este proceso. iOS detiene cualquier proceso cuyo código no coincide con su firma; solo un ataque al sistema, o un jailbreak, mantiene en marcha un proceso así.",
      "Behavioural detection: no published indicator names this process. iOS stops any process whose code does not match its signature; only an attack on the system, or a jailbreak, keeps such a process running.",
      "Détection comportementale : aucun indicateur publié ne cite ce processus. iOS arrête tout processus dont le code ne correspond plus à sa signature ; seule une attaque du système, ou un jailbreak, maintient un tel processus en marche.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diesen Prozess. iOS beendet jeden Prozess, dessen Code nicht zu seiner Signatur passt; nur ein Angriff auf das System oder ein Jailbreak hält einen solchen Prozess am Laufen.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo processo. iOS ferma ogni processo il cui codice non corrisponde alla sua firma; solo un attacco al sistema, o un jailbreak, tiene in esecuzione un processo così.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este processo. O iOS para qualquer processo cujo código não corresponde à sua assinatura; só um ataque ao sistema, ou um jailbreak, mantém um processo assim em execução.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this process\. Only Apple's system starts programs/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este proceso. En un iPhone solo el sistema de Apple inicia programas; una app que lo hace se ha saltado los límites que iOS pone a las apps.",
      "Behavioural detection: no published indicator names this process. On an iPhone only Apple’s system starts programs; an app that does has escaped the limits iOS sets for apps.",
      "Détection comportementale : aucun indicateur publié ne cite ce processus. Sur un iPhone, seul le système d’Apple lance des programmes ; une application qui le fait a échappé aux limites qu’iOS impose aux applications.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diesen Prozess. Auf einem iPhone startet nur Apples System Programme; eine App, die das tut, hat die Grenzen verlassen, die iOS Apps setzt.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo processo. Su un iPhone solo il sistema di Apple avvia programmi; un’app che lo fa è uscita dai limiti che iOS impone alle app.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este processo. Num iPhone só o sistema da Apple inicia programas; uma app que o faz escapou aos limites que o iOS impõe às apps.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this app\. Only Apple's system and Apple's own apps/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra esta app. Solo el sistema de Apple y las apps de Apple llevan esta firma; una app que la tiene se instaló aprovechando un fallo de iOS.",
      "Behavioural detection: no published indicator names this app. Only Apple’s system and Apple’s own apps carry this signature; an app that has it was installed by exploiting a flaw in iOS.",
      "Détection comportementale : aucun indicateur publié ne cite cette application. Seuls le système d’Apple et les applications d’Apple portent cette signature ; une application qui l’a a été installée en exploitant une faille d’iOS.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diese App. Nur Apples System und Apples eigene Apps tragen diese Signatur; eine App, die sie hat, wurde über eine Schwachstelle von iOS installiert.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questa app. Solo il sistema di Apple e le app di Apple hanno questa firma; un’app che ce l’ha è stata installata sfruttando una falla di iOS.",
      "Deteção por comportamento: nenhum indicador publicado nomeia esta app. Só o sistema da Apple e as apps da Apple têm esta assinatura; uma app que a tem foi instalada aproveitando uma falha do iOS.",
    ),
  ],
  [
    /^Review point: the name appears only in what was written or read in an app/,
    t(
      "Punto a revisar: el nombre solo aparece en algo que se escribió o se leyó en una app (una conversación, una nota, una página guardada en caché, un documento o algo recibido), no en un ajuste ni en una conexión. Puede que alguien leyera o preguntara sobre él; el spyware deja sus direcciones en los ajustes, las conexiones y los registros del sistema, que se revisaron por separado.",
      "Review point: the name appears only in what was written or read in an app (a conversation, a note, a page kept in a cache, a document or something received), not in a setting or a connection. Someone may have read or asked about it; spyware leaves its addresses in settings, connections and the system’s records, which were checked separately.",
      "Point à vérifier : le nom n’apparaît que dans ce qui a été écrit ou lu dans une application (une conversation, une note, une page gardée en cache, un document ou quelque chose de reçu), pas dans un réglage ni dans une connexion. Quelqu’un l’a peut-être lu ou s’est renseigné ; un logiciel espion laisse ses adresses dans les réglages, les connexions et les journaux du système, vérifiés à part.",
      "Prüfpunkt: Der Name kommt nur in etwas vor, das in einer App geschrieben oder gelesen wurde (ein Chat, eine Notiz, eine im Cache gespeicherte Seite, ein Dokument oder etwas Empfangenes), nicht in einer Einstellung oder Verbindung. Vielleicht hat jemand darüber gelesen oder danach gefragt; Spyware hinterlässt ihre Adressen in Einstellungen, Verbindungen und Systemprotokollen, die separat geprüft wurden.",
      "Punto da verificare: il nome compare solo in qualcosa scritto o letto in un’app (una conversazione, una nota, una pagina salvata in cache, un documento o qualcosa ricevuto), non in un’impostazione né in una connessione. Qualcuno potrebbe averne letto o chiesto; lo spyware lascia i suoi indirizzi nelle impostazioni, nelle connessioni e nei registri del sistema, controllati a parte.",
      "Ponto a rever: o nome só aparece em algo que se escreveu ou leu numa app (uma conversa, uma nota, uma página guardada em cache, um documento ou algo recebido), não numa definição nem numa ligação. Alguém pode ter lido ou perguntado sobre ele; o spyware deixa os seus endereços nas definições, nas ligações e nos registos do sistema, que foram verificados à parte.",
    ),
  ],
  [
    /^If you do not remember reading or writing about it, keep the report/,
    t(
      "Si no recuerdas haber leído o escrito sobre ello, conserva el informe y pide a un experto que revise el móvil.",
      "If you do not remember reading or writing about it, keep the report and ask an expert to review the phone.",
      "Si vous ne vous souvenez pas d’avoir lu ou écrit à ce sujet, conservez le rapport et faites examiner le téléphone par un expert.",
      "Wenn Sie sich nicht erinnern, darüber gelesen oder geschrieben zu haben, bewahren Sie den Bericht auf und lassen Sie das Telefon von einer Fachperson prüfen.",
      "Se non ricordi di averne letto o scritto, conserva il rapporto e fai controllare il telefono da un esperto.",
      "Se não se lembra de ter lido ou escrito sobre isso, guarde o relatório e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Review point: a single frame outside every library is most often/,
    t(
      "Punto a revisar: un único marco fuera de todas las bibliotecas suele ser el propio registro del móvil desviándose un paso al recorrer la pila, no código. El código inyectado por un ataque aparece en varios sitios.",
      "Review point: a single frame outside every library is most often the phone’s own record of the stack going astray for one step, not code. Code injected by an attack shows at several places.",
      "Point à vérifier : une seule trame hors de toutes les bibliothèques vient le plus souvent du relevé de la pile par le téléphone, qui s’égare d’un pas, et non de code. Le code injecté par une attaque apparaît à plusieurs endroits.",
      "Prüfpunkt: Ein einzelner Frame außerhalb aller Bibliotheken ist meist ein Schritt, bei dem das Telefon beim Aufzeichnen des Stacks danebenliegt, kein Code. Von einem Angriff eingeschleuster Code zeigt sich an mehreren Stellen.",
      "Punto da verificare: un singolo frame fuori da tutte le librerie è quasi sempre il telefono che, registrando lo stack, sbaglia un passo, non codice. Il codice iniettato da un attacco compare in più punti.",
      "Ponto a rever: um único quadro fora de todas as bibliotecas é quase sempre o registo da pilha feito pelo telemóvel a desviar-se num passo, não código. O código injetado por um ataque aparece em vários sítios.",
    ),
  ],
  [
    /^Run the check again later\. If it appears again, or in other Apple processes/,
    t(
      "Vuelve a hacer la comprobación más tarde. Si aparece otra vez, o en otros procesos de Apple, conserva el informe y pide a un experto que revise el móvil antes de restablecerlo o actualizarlo.",
      "Run the check again later. If it appears again, or in other Apple processes, keep the report and ask an expert to review the phone before resetting or updating it.",
      "Refaites la vérification plus tard. Si cela réapparaît, ou dans d’autres processus d’Apple, conservez le rapport et faites examiner le téléphone par un expert avant de le réinitialiser ou de le mettre à jour.",
      "Wiederholen Sie die Prüfung später. Wenn es erneut oder in anderen Apple-Prozessen auftaucht, bewahren Sie den Bericht auf und lassen Sie das Telefon von einer Fachperson prüfen, bevor Sie es zurücksetzen oder aktualisieren.",
      "Ripeti il controllo più tardi. Se compare di nuovo, o in altri processi di Apple, conserva il rapporto e fai controllare il telefono da un esperto prima di ripristinarlo o aggiornarlo.",
      "Repita a verificação mais tarde. Se voltar a aparecer, ou noutros processos da Apple, guarde o relatório e peça a um especialista que reveja o telemóvel antes de o repor ou atualizar.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this code\./,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este código. En un iPhone el código solo se ejecuta desde programas y bibliotecas firmados; código fuera de ellos en un proceso de Apple es la forma en que un ataque ejecuta el código que ha inyectado.",
      "Behavioural detection: no published indicator names this code. On an iPhone, code runs only from signed programs and libraries; code outside them in an Apple process is how an attack runs code it has injected.",
      "Détection comportementale : aucun indicateur publié ne cite ce code. Sur un iPhone, le code ne s’exécute que depuis des programmes et des bibliothèques signés ; du code hors de ceux-ci dans un processus d’Apple est la façon dont une attaque exécute le code qu’elle a injecté.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diesen Code. Auf einem iPhone läuft Code nur aus signierten Programmen und Bibliotheken; Code außerhalb davon in einem Apple-Prozess ist die Art, wie ein Angriff eingeschleusten Code ausführt.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo codice. Su un iPhone il codice viene eseguito solo da programmi e librerie firmati; codice fuori da essi in un processo di Apple è il modo in cui un attacco esegue il codice che ha iniettato.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este código. Num iPhone o código só é executado a partir de programas e bibliotecas assinados; código fora deles num processo da Apple é a forma como um ataque executa o código que injetou.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this library\./,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra esta biblioteca. El spyware que se esconde dentro de otros procesos carga su código desde carpetas así; las herramientas de jailbreak también pueden hacerlo.",
      "Behavioural detection: no published indicator names this library. Spyware that hides inside other processes loads its code from such folders; jailbreak tools can too.",
      "Détection comportementale : aucun indicateur publié ne cite cette bibliothèque. Les logiciels espions qui se cachent dans d’autres processus chargent leur code depuis de tels dossiers ; les outils de jailbreak peuvent aussi le faire.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diese Bibliothek. Spyware, die sich in anderen Prozessen versteckt, lädt ihren Code aus solchen Ordnern; Jailbreak-Tools können das auch.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questa libreria. Lo spyware che si nasconde dentro altri processi carica il suo codice da cartelle simili; anche gli strumenti di jailbreak possono farlo.",
      "Deteção por comportamento: nenhum indicador publicado nomeia esta biblioteca. O spyware que se esconde dentro de outros processos carrega o seu código a partir de pastas assim; as ferramentas de jailbreak também o podem fazer.",
    ),
  ],
  [
    /^Review point: developers install their own apps this way/,
    t(
      "Punto a revisar: los desarrolladores instalan así sus propias apps, y algunas herramientas instalan así apps de fuera de la App Store. El stalkerware que instala alguien con acceso al móvil puede llegar de la misma forma.",
      "Point to review: developers install their own apps this way, and some tools install apps from outside the App Store like this. Stalkerware installed by someone with access to the phone can arrive the same way.",
      "Point à vérifier : les développeurs installent ainsi leurs propres applications, et certains outils installent ainsi des applications hors de l’App Store. Un stalkerware installé par quelqu’un ayant accès au téléphone peut arriver de la même façon.",
      "Zu prüfender Punkt: Entwickler installieren so ihre eigenen Apps, und manche Tools installieren so Apps außerhalb des App Store. Stalkerware, die jemand mit Zugang zum Gerät installiert, kann auf dieselbe Weise kommen.",
      "Punto da verificare: gli sviluppatori installano così le proprie app, e alcuni strumenti installano così app esterne all’App Store. Lo stalkerware installato da qualcuno con accesso al telefono può arrivare allo stesso modo.",
      "Ponto a rever: os programadores instalam assim as suas próprias apps, e algumas ferramentas instalam assim apps de fora da App Store. O stalkerware instalado por alguém com acesso ao telemóvel pode chegar da mesma forma.",
    ),
  ],
  [
    /^If you did not install this app from a computer yourself, keep the report/,
    t(
      "Si no instalaste tú esta app desde un ordenador, conserva el informe y pide a un experto que revise el móvil antes de eliminarla; después cambia la contraseña de tu cuenta de Apple.",
      "If you did not install this app from a computer yourself, keep the report and ask an expert to review the phone before deleting it; then change your Apple Account password.",
      "Si vous n’avez pas installé vous-même cette application depuis un ordinateur, conservez le rapport et faites examiner le téléphone par un expert avant de la supprimer ; changez ensuite le mot de passe de votre compte Apple.",
      "Wenn Sie diese App nicht selbst von einem Computer installiert haben, bewahren Sie den Bericht auf und lassen Sie das Telefon von einer Fachperson prüfen, bevor Sie sie löschen; ändern Sie danach das Passwort Ihres Apple Accounts.",
      "Se non hai installato tu questa app da un computer, conserva il rapporto e fai controllare il telefono da un esperto prima di eliminarla; poi cambia la password del tuo Account Apple.",
      "Se não instalou esta app a partir de um computador, guarde o relatório e peça a um especialista que reveja o telemóvel antes de a apagar; depois altere a palavra-passe da sua Conta Apple.",
    ),
  ],
  [
    /^Review point: this protection stops a process that follows a forged code pointer/,
    t(
      "Punto a revisar: esta protección detiene un proceso que sigue un puntero de código falsificado, que es como un ataque toma el control; un intento fallido lo hace fallar. Un error del software de Apple también puede provocarlo.",
      "Point to review: this protection stops a process that follows a forged code pointer, which is how an attack takes control; a failed attempt makes it crash. A bug in Apple’s software can cause it too.",
      "Point à vérifier : cette protection arrête un processus qui suit un pointeur de code falsifié, c’est ainsi qu’une attaque prend le contrôle ; une tentative ratée le fait planter. Un bug du logiciel d’Apple peut aussi le provoquer.",
      "Zu prüfender Punkt: Dieser Schutz stoppt einen Prozess, der einem gefälschten Codezeiger folgt, so übernimmt ein Angriff die Kontrolle; ein fehlgeschlagener Versuch bringt ihn zum Absturz. Auch ein Fehler in Apples Software kann das auslösen.",
      "Punto da verificare: questa protezione ferma un processo che segue un puntatore di codice falsificato, che è il modo in cui un attacco prende il controllo; un tentativo fallito lo fa arrestare. Anche un bug del software di Apple può causarlo.",
      "Ponto a rever: esta proteção para um processo que segue um ponteiro de código falsificado, que é como um ataque toma o controlo; uma tentativa falhada fá-lo falhar. Um erro do software da Apple também o pode provocar.",
    ),
  ],
  [
    /^If you are at risk of targeted surveillance, update iOS, turn on Lockdown Mode/,
    t(
      "Si corres riesgo de vigilancia dirigida, actualiza iOS, activa el Modo de Aislamiento y pide a un experto que revise el móvil.",
      "If you are at risk of targeted surveillance, update iOS, turn on Lockdown Mode and ask an expert to review the phone.",
      "Si vous risquez une surveillance ciblée, mettez à jour iOS, activez le mode Isolement et faites examiner le téléphone par un expert.",
      "Wenn Ihnen gezielte Überwachung droht, aktualisieren Sie iOS, aktivieren Sie den Blockierungsmodus und lassen Sie das Gerät prüfen.",
      "Se rischi una sorveglianza mirata, aggiorna iOS, attiva la modalità di isolamento e fai esaminare il telefono da un esperto.",
      "Se corre risco de vigilância dirigida, atualize o iOS, ative o Modo de Bloqueio e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this process\. Every app process runs with the user ID/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este proceso. Todo proceso de una app se ejecuta con el identificador de usuario de una app instalada; uno que no pertenece a ninguna viene de una app oculta en las dos listas, como Predator ocultaba sus apps. Una app instalada o eliminada durante el análisis también puede causarlo una vez.",
      "Behavioural detection: no published indicator names this process. Every app process runs with the user ID of an installed app; one that belongs to none comes from an app hidden from both lists, as Predator hid its apps. An app installed or removed while the scan ran can also cause it once.",
      "Détection comportementale : aucun indicateur publié ne cite ce processus. Tout processus d’application s’exécute avec l’identifiant utilisateur d’une application installée ; celui qui n’appartient à aucune vient d’une application cachée des deux listes, comme Predator cachait ses applications. Une application installée ou supprimée pendant l’analyse peut aussi le provoquer une fois.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diesen Prozess. Jeder App-Prozess läuft mit der Nutzerkennung einer installierten App; einer, der zu keiner gehört, stammt von einer App, die in beiden Listen versteckt ist, wie Predator seine Apps versteckte. Eine während der Prüfung installierte oder entfernte App kann das auch einmal verursachen.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo processo. Ogni processo di un’app viene eseguito con l’ID utente di un’app installata; uno che non appartiene a nessuna proviene da un’app nascosta in entrambi gli elenchi, come Predator nascondeva le sue app. Anche un’app installata o rimossa durante l’analisi può causarlo una volta.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este processo. Todo o processo de uma app é executado com o identificador de utilizador de uma app instalada; um que não pertence a nenhuma vem de uma app oculta das duas listas, como o Predator ocultava as suas apps. Uma app instalada ou removida durante a análise também o pode causar uma vez.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this process\. Apps never run as root/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este proceso. Las apps nunca se ejecutan como root; un proceso que lo hace dentro del aislamiento de una app ha escapado de él por un fallo de Android, como hacen los exploits de root.",
      "Behavioural detection: no published indicator names this process. Apps never run as root; a process that does inside an app’s sandbox has escaped it through a flaw in Android, as root exploits do.",
      "Détection comportementale : aucun indicateur publié ne cite ce processus. Les applications ne s’exécutent jamais en root ; un processus qui le fait dans le bac à sable d’une application en est sorti par une faille d’Android, comme le font les exploits root.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diesen Prozess. Apps laufen nie als Root; ein Prozess, der das in der Sandbox einer App tut, ist über eine Schwachstelle von Android aus ihr ausgebrochen, wie Root-Exploits es tun.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo processo. Le app non vengono mai eseguite come root; un processo che lo fa nella sandbox di un’app ne è uscito tramite una falla di Android, come fanno gli exploit di root.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este processo. As apps nunca são executadas como root; um processo que o faz dentro do isolamento de uma app escapou dele por uma falha do Android, como fazem os exploits de root.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this program\. Android's own programs/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este programa. Los programas de Android se ejecutan desde sus particiones de solo lectura; los implantes colocados con exploits de root, como el de Predator, se ejecutaban desde carpetas escribibles como esta.",
      "Behavioural detection: no published indicator names this program. Android’s own programs run from its read-only partitions; implants planted through root exploits, such as Predator’s, ran from writable folders like this one.",
      "Détection comportementale : aucun indicateur publié ne cite ce programme. Les programmes d’Android s’exécutent depuis ses partitions en lecture seule ; les implants posés par des exploits root, comme celui de Predator, tournaient depuis des dossiers inscriptibles comme celui-ci.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt dieses Programm. Androids eigene Programme laufen aus seinen schreibgeschützten Partitionen; über Root-Exploits platzierte Implantate wie das von Predator liefen aus beschreibbaren Ordnern wie diesem.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo programma. I programmi di Android vengono eseguiti dalle sue partizioni di sola lettura; gli impianti piazzati con exploit di root, come quello di Predator, venivano eseguiti da cartelle scrivibili come questa.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este programa. Os programas do Android são executados a partir das suas partições só de leitura; os implantes colocados com exploits de root, como o do Predator, eram executados a partir de pastas graváveis como esta.",
    ),
  ],
  [
    /^Review point: developers and some tools run programs this way from a computer/,
    t(
      "Punto a revisar: los desarrolladores y algunas herramientas ejecutan programas así desde un ordenador. Alguien con acceso al móvil también puede hacerlo, para vigilarlo o para dar más permisos a una app.",
      "Point to review: developers and some tools run programs this way from a computer. Someone with access to the phone can do it too, to watch it or to give an app more permissions.",
      "Point à vérifier : les développeurs et certains outils lancent ainsi des programmes depuis un ordinateur. Quelqu’un ayant accès au téléphone peut aussi le faire, pour le surveiller ou donner plus de permissions à une application.",
      "Zu prüfender Punkt: Entwickler und manche Tools starten so Programme von einem Computer aus. Jemand mit Zugang zum Gerät kann das auch, um es zu überwachen oder einer App mehr Berechtigungen zu geben.",
      "Punto da verificare: gli sviluppatori e alcuni strumenti avviano così programmi da un computer. Anche qualcuno con accesso al telefono può farlo, per sorvegliarlo o per dare più permessi a un’app.",
      "Ponto a rever: os programadores e algumas ferramentas executam programas assim a partir de um computador. Alguém com acesso ao telemóvel também o pode fazer, para o vigiar ou dar mais permissões a uma app.",
    ),
  ],
  [
    /^Review point: only apps signed with the phone maker's own key/,
    t(
      "Punto a revisar: solo las apps firmadas con la clave del propio fabricante pueden hacerlo. Algunos fabricantes instalan así sus apps; estas claves también se han filtrado y han firmado malware que luego controla el móvil.",
      "Point to review: only apps signed with the phone maker’s own key can do this. Some makers install their apps this way; such keys have also leaked and signed malware that then controls the phone.",
      "Point à vérifier : seules les applications signées avec la clé du fabricant peuvent le faire. Certains fabricants installent ainsi leurs applications ; ces clés ont aussi fuité et signé des logiciels malveillants qui contrôlent ensuite le téléphone.",
      "Zu prüfender Punkt: Nur mit dem eigenen Schlüssel des Herstellers signierte Apps können das. Manche Hersteller installieren so ihre Apps; solche Schlüssel sind auch durchgesickert und haben Schadsoftware signiert, die dann das Gerät steuert.",
      "Punto da verificare: solo le app firmate con la chiave del produttore possono farlo. Alcuni produttori installano così le loro app; queste chiavi sono anche trapelate e hanno firmato malware che poi controlla il telefono.",
      "Ponto a rever: só as apps assinadas com a chave do próprio fabricante o podem fazer. Alguns fabricantes instalam assim as suas apps; estas chaves também foram divulgadas e assinaram malware que depois controla o telemóvel.",
    ),
  ],
  [
    /^Do not reset the phone yet: preserve the report, keep the phone away/,
    t(
      "No restablezcas el móvil todavía: conserva el informe, mantén el móvil lejos de conversaciones delicadas y contacta con un especialista en respuesta a incidentes o una organización de apoyo a personas vigiladas.",
      "Do not reset the phone yet: keep the report, keep the phone away from sensitive conversations and contact an incident responder or an organisation that supports people under surveillance.",
      "Ne réinitialisez pas encore le téléphone : conservez le rapport, tenez le téléphone à l’écart des conversations sensibles et contactez un spécialiste de la réponse aux incidents ou une association d’aide aux personnes surveillées.",
      "Setzen Sie das Gerät noch nicht zurück: Bewahren Sie den Bericht auf, halten Sie das Gerät von vertraulichen Gesprächen fern und wenden Sie sich an Fachleute für Vorfallsreaktion oder eine Hilfsorganisation für Überwachte.",
      "Non ripristinare ancora il telefono: conserva il rapporto, tieni il telefono lontano dalle conversazioni delicate e contatta uno specialista di risposta agli incidenti o un’organizzazione di supporto alle persone sorvegliate.",
      "Não reponha o telemóvel ainda: guarde o relatório, mantenha o telemóvel longe de conversas sensíveis e contacte um especialista em resposta a incidentes ou uma organização de apoio a pessoas vigiadas.",
    ),
  ],
  [
    /^If you do not recognise it, ask an expert to review the phone before you keep using it/,
    t(
      "Si no lo reconoces, pide a un experto que revise el móvil antes de seguir usándolo para comunicaciones delicadas.",
      "If you do not recognise it, ask an expert to review the phone before you keep using it for sensitive communication.",
      "Si vous ne le reconnaissez pas, faites examiner le téléphone par un expert avant de continuer à l’utiliser pour des échanges sensibles.",
      "Wenn Sie es nicht kennen, lassen Sie das Gerät prüfen, bevor Sie es weiter für vertrauliche Kommunikation nutzen.",
      "Se non lo riconosci, fai esaminare il telefono da un esperto prima di continuare a usarlo per comunicazioni delicate.",
      "Se não o reconhece, peça a um especialista que reveja o telemóvel antes de continuar a usá-lo para comunicações sensíveis.",
    ),
  ],
  [
    /^The system log of the sysdiagnose was read in part: it was larger than the analysis limits or partly unreadable\. Programs that ran only in the unread part were not checked\.$/,
    t(
      "El registro del sistema del sysdiagnose se leyó en parte: superaba los límites del análisis o una parte no se podía leer. Los programas que solo aparecen en la parte no leída no se revisaron.",
      "The system log of the sysdiagnose was read in part: it was larger than the analysis limits or partly unreadable. Programs that ran only in the unread part were not checked.",
      "Le journal du système du sysdiagnose a été lu en partie : il dépassait les limites de l’analyse ou était en partie illisible. Les programmes présents seulement dans la partie non lue n’ont pas été vérifiés.",
      "Das Systemprotokoll des Sysdiagnose wurde teilweise gelesen: Es überschritt die Analysegrenzen oder war teilweise unlesbar. Programme, die nur im ungelesenen Teil vorkommen, wurden nicht geprüft.",
      "Il registro di sistema del sysdiagnose è stato letto in parte: superava i limiti dell’analisi o era in parte illeggibile. I programmi presenti solo nella parte non letta non sono stati controllati.",
      "O registo do sistema do sysdiagnose foi lido em parte: excedia os limites da análise ou era em parte ilegível. Os programas presentes apenas na parte não lida não foram verificados.",
    ),
  ],
  [
    /^A phone without current security updates is easier to attack\. This is not a sign of spyware\.$/,
    t(
      "Un móvil sin las actualizaciones de seguridad al día es más fácil de atacar. No es una señal de spyware.",
      "A phone without current security updates is easier to attack. This is not a sign of spyware.",
      "Un téléphone sans mises à jour de sécurité récentes est plus facile à attaquer. Ce n’est pas un signe de logiciel espion.",
      "Ein Telefon ohne aktuelle Sicherheitsupdates ist leichter angreifbar. Das ist kein Zeichen für Spyware.",
      "Un telefono senza aggiornamenti di sicurezza recenti è più facile da attaccare. Non è un segno di spyware.",
      "Um telemóvel sem as atualizações de segurança em dia é mais fácil de atacar. Não é um sinal de spyware.",
    ),
  ],
  [
    /^A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities\. This is not a sign of spyware\. Manufacturers publish Google's fixes with some delay\.$/,
    t(
      "Un móvil sin las actualizaciones de seguridad al día es más fácil de atacar; el spyware mercenario usa precisamente esas vulnerabilidades. No es una señal de spyware. Los fabricantes publican las correcciones de Google con cierto retraso.",
      "A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities. This is not a sign of spyware. Manufacturers publish Google's fixes with some delay.",
      "Un téléphone sans mises à jour de sécurité récentes est plus facile à attaquer ; les logiciels espions mercenaires exploitent justement ces vulnérabilités. Ce n’est pas un signe de logiciel espion. Les fabricants publient les correctifs de Google avec un certain retard.",
      "Ein Telefon ohne aktuelle Sicherheitsupdates ist leichter angreifbar; Söldner-Spyware nutzt genau solche Schwachstellen. Das ist kein Zeichen für Spyware. Die Hersteller veröffentlichen Googles Korrekturen mit etwas Verzögerung.",
      "Un telefono senza aggiornamenti di sicurezza recenti è più facile da attaccare; lo spyware mercenario sfrutta proprio queste vulnerabilità. Non è un segno di spyware. I produttori pubblicano le correzioni di Google con un certo ritardo.",
      "Um telemóvel sem as atualizações de segurança em dia é mais fácil de atacar; o spyware mercenário usa precisamente essas vulnerabilidades. Não é um sinal de spyware. Os fabricantes publicam as correções da Google com algum atraso.",
    ),
  ],
  [
    /^A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities\. This is not a sign of spyware\.$/,
    t(
      "Un móvil sin las actualizaciones de seguridad al día es más fácil de atacar; el spyware mercenario usa precisamente esas vulnerabilidades. No es una señal de spyware.",
      "A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities. This is not a sign of spyware.",
      "Un téléphone sans mises à jour de sécurité récentes est plus facile à attaquer ; les logiciels espions mercenaires exploitent justement ces vulnérabilités. Ce n’est pas un signe de logiciel espion.",
      "Ein Telefon ohne aktuelle Sicherheitsupdates ist leichter angreifbar; Söldner-Spyware nutzt genau solche Schwachstellen. Das ist kein Zeichen für Spyware.",
      "Un telefono senza aggiornamenti di sicurezza recenti è più facile da attaccare; lo spyware mercenario sfrutta proprio queste vulnerabilità. Non è un segno di spyware.",
      "Um telemóvel sem as atualizações de segurança em dia é mais fácil de atacar; o spyware mercenário usa precisamente essas vulnerabilidades. Não é um sinal de spyware.",
    ),
  ],
  [
    /^Update iOS in Settings, General, Software Update\. If this iPhone cannot update any more, consider replacing it\.$/,
    t(
      "Actualiza iOS en Ajustes > General > Actualización de software. Si este iPhone ya no puede actualizarse, plantéate cambiarlo.",
      "Update iOS in Settings, General, Software Update. If this iPhone cannot update any more, consider replacing it.",
      "Mettez à jour iOS dans Réglages > Général > Mise à jour logicielle. Si cet iPhone ne peut plus être mis à jour, envisagez de le remplacer.",
      "Aktualisieren Sie iOS unter Einstellungen > Allgemein > Softwareupdate. Wenn sich dieses iPhone nicht mehr aktualisieren lässt, sollten Sie es ersetzen.",
      "Aggiorna iOS in Impostazioni > Generali > Aggiornamento software. Se questo iPhone non può più essere aggiornato, valuta di sostituirlo.",
      "Atualize o iOS em Definições > Geral > Atualização de software. Se este iPhone já não puder ser atualizado, pondere substituí-lo.",
    ),
  ],
  [
    /^Update to iOS (\S+) in Settings, General, Software Update\.$/,
    t(
      "Actualiza a iOS {0} en Ajustes > General > Actualización de software.",
      "Update to iOS {0} in Settings, General, Software Update.",
      "Passez à iOS {0} dans Réglages > Général > Mise à jour logicielle.",
      "Aktualisieren Sie auf iOS {0} unter Einstellungen > Allgemein > Softwareupdate.",
      "Aggiorna a iOS {0} in Impostazioni > Generali > Aggiornamento software.",
      "Atualize para o iOS {0} em Definições > Geral > Atualização de software.",
    ),
  ],
  [
    /^Install the pending updates in Settings, System, Software update\. If the manufacturer no longer publishes any, consider replacing the phone\.$/,
    t(
      "Instala las actualizaciones pendientes en Ajustes > Sistema > Actualización de software. Si el fabricante ya no publica ninguna, plantéate cambiar de móvil.",
      "Install the pending updates in Settings, System, Software update. If the manufacturer no longer publishes any, consider replacing the phone.",
      "Installez les mises à jour en attente dans Paramètres > Système > Mise à jour logicielle. Si le fabricant n’en publie plus, envisagez de changer de téléphone.",
      "Installieren Sie die ausstehenden Updates unter Einstellungen > System > Softwareupdate. Wenn der Hersteller keine mehr veröffentlicht, sollten Sie das Telefon ersetzen.",
      "Installa gli aggiornamenti in sospeso in Impostazioni > Sistema > Aggiornamento software. Se il produttore non ne pubblica più, valuta di cambiare telefono.",
      "Instale as atualizações pendentes em Definições > Sistema > Atualização de software. Se o fabricante já não publicar nenhuma, pondere trocar de telemóvel.",
    ),
  ],
  [
    /^Check when this was seen\. If it is recent and you do not recognise it, have the phone reviewed by an expert; an old visit to an address that has since changed hands is not a sign of infection\.$/,
    t(
      "Mira cuándo se vio. Si es reciente y no lo reconoces, pide a un experto que revise el móvil; una visita antigua a una dirección que desde entonces ha cambiado de manos no es señal de infección.",
      "Check when this was seen. If it is recent and you do not recognise it, have the phone reviewed by an expert; an old visit to an address that has since changed hands is not a sign of infection.",
      "Regardez quand cela a été vu. Si c’est récent et que vous ne le reconnaissez pas, faites examiner le téléphone par un expert ; une ancienne visite d’une adresse qui a depuis changé de mains n’est pas un signe d’infection.",
      "Prüfen Sie, wann das gesehen wurde. Ist es neu und erkennen Sie es nicht, lassen Sie das Telefon von einer Fachperson prüfen; ein alter Besuch einer Adresse, die seither den Besitzer gewechselt hat, ist kein Zeichen einer Infektion.",
      "Controlla quando è stato visto. Se è recente e non lo riconosci, fai esaminare il telefono da un esperto; una vecchia visita a un indirizzo che da allora ha cambiato proprietario non è un segno di infezione.",
      "Veja quando foi visto. Se for recente e não o reconhecer, peça a um especialista que reveja o telemóvel; uma visita antiga a um endereço que entretanto mudou de mãos não é sinal de infeção.",
    ),
  ],
  [
    /^MVT alert matching a domain or address published years ago: it may belong to someone else today\. A match in old messages or history still points to that time\.$/,
    t(
      "Alerta de MVT sobre un dominio o una dirección publicados hace años: hoy puede pertenecer a otra persona. Una coincidencia en mensajes o historial antiguos sigue apuntando a aquella época.",
      "MVT alert about a domain or address published years ago: it may belong to someone else today. A match in old messages or history still points to that time.",
      "Alerte MVT sur un domaine ou une adresse publiés il y a des années : ils peuvent appartenir à quelqu’un d’autre aujourd’hui. Une correspondance dans d’anciens messages ou un ancien historique renvoie toujours à cette époque.",
      "MVT-Warnung zu einer vor Jahren veröffentlichten Domain oder Adresse: Sie kann heute jemand anderem gehören. Ein Treffer in alten Nachrichten oder im alten Verlauf verweist weiterhin auf diese Zeit.",
      "Avviso di MVT su un dominio o un indirizzo pubblicati anni fa: oggi può appartenere a qualcun altro. Una corrispondenza in messaggi o cronologia vecchi rimanda comunque a quel periodo.",
      "Alerta do MVT sobre um domínio ou endereço publicados há anos: hoje pode pertencer a outra pessoa. Uma correspondência em mensagens ou histórico antigos continua a apontar para essa época.",
    ),
  ],
  [
    /^(.+) publishes the certificates that sign its app \((\S+), checked (\S+)\)\. A copy signed with another certificate was rebuilt by someone else; it may be a modified client the person installed knowingly, or spyware disguised as the app\.$/,
    t(
      "{0} publica los certificados que firman su app ({1}, comprobado el {2}). Una copia firmada con otro certificado la ha recompilado otra persona: puede ser un cliente modificado instalado a sabiendas o spyware disfrazado de esa app.",
      "{0} publishes the certificates that sign its app ({1}, checked {2}). A copy signed with another certificate was rebuilt by someone else: it may be a modified client installed knowingly, or spyware disguised as the app.",
      "{0} publie les certificats qui signent son application ({1}, vérifié le {2}). Une copie signée avec un autre certificat a été recompilée par quelqu’un d’autre : il peut s’agir d’un client modifié installé en connaissance de cause ou d’un logiciel espion déguisé en cette application.",
      "{0} veröffentlicht die Zertifikate, mit denen seine App signiert ist ({1}, geprüft am {2}). Eine mit einem anderen Zertifikat signierte Kopie wurde von Dritten neu gebaut: Es kann ein bewusst installierter modifizierter Client sein oder als diese App getarnte Spyware.",
      "{0} pubblica i certificati che firmano la sua app ({1}, verificato il {2}). Una copia firmata con un altro certificato è stata ricompilata da qualcun altro: può essere un client modificato installato consapevolmente o uno spyware travestito da quell’app.",
      "A {0} publica os certificados que assinam a sua app ({1}, verificado a {2}). Uma cópia assinada com outro certificado foi recompilada por outra pessoa: pode ser um cliente modificado instalado conscientemente ou spyware disfarçado dessa app.",
    ),
  ],
  [
    /^Uninstall this copy and install (.+) only from Google Play or its official website\. If you did not install this copy yourself, have the phone reviewed by an expert first\.$/,
    t(
      "Desinstala esta copia e instala {0} solo desde Google Play o desde su web oficial. Si no instalaste tú esta copia, pide primero a un experto que revise el móvil.",
      "Uninstall this copy and install {0} only from Google Play or its official website. If you did not install this copy yourself, have the phone reviewed by an expert first.",
      "Désinstallez cette copie et installez {0} uniquement depuis Google Play ou son site officiel. Si vous n’avez pas installé cette copie vous-même, faites d’abord examiner le téléphone par un expert.",
      "Deinstallieren Sie diese Kopie und installieren Sie {0} nur aus Google Play oder von der offiziellen Website. Wenn Sie diese Kopie nicht selbst installiert haben, lassen Sie das Telefon zuerst von einer Fachperson prüfen.",
      "Disinstalla questa copia e installa {0} solo da Google Play o dal suo sito ufficiale. Se non hai installato tu questa copia, fai prima esaminare il telefono da un esperto.",
      "Desinstale esta cópia e instale a {0} apenas a partir do Google Play ou do seu site oficial. Se não foi você que instalou esta cópia, peça primeiro a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Review point: a file that lists many known spyware addresses is usually the block list/,
    t(
      "Punto a revisar: un archivo que enumera muchas direcciones de spyware conocidas suele ser la lista de bloqueo de una app de seguridad o de un bloqueador de contenido, no un rastro de infección.",
      "Point to review: a file that lists many known spyware addresses is usually the block list of a security app or content blocker, not a trace of an infection.",
      "Point à vérifier : un fichier qui énumère de nombreuses adresses de logiciels espions connues est généralement la liste de blocage d’une application de sécurité ou d’un bloqueur de contenu, et non une trace d’infection.",
      "Zu prüfender Punkt: Eine Datei, die viele bekannte Spyware-Adressen auflistet, ist meist die Sperrliste einer Sicherheits-App oder eines Inhaltsblockers, keine Spur einer Infektion.",
      "Punto da verificare: un file che elenca molti indirizzi di spyware noti è di solito l’elenco di blocco di un’app di sicurezza o di un blocco contenuti, non una traccia di infezione.",
      "Ponto a rever: um ficheiro que enumera muitos endereços de spyware conhecidos costuma ser a lista de bloqueio de uma app de segurança ou de um bloqueador de conteúdos, não um vestígio de infeção.",
    ),
  ],
  [
    /^If you do not recognise the app this file belongs to, ask an expert to review the phone\.$/,
    t(
      "Si no reconoces la app a la que pertenece este archivo, pide a un experto que revise el móvil.",
      "If you do not recognise the app this file belongs to, ask an expert to review the phone.",
      "Si vous ne reconnaissez pas l’application à laquelle appartient ce fichier, demandez à un expert d’examiner le téléphone.",
      "Wenn Sie die App, zu der diese Datei gehört, nicht kennen, lassen Sie das Telefon von einer Fachperson prüfen.",
      "Se non riconosci l’app a cui appartiene questo file, chiedi a un esperto di esaminare il telefono.",
      "Se não reconhece a app a que pertence este ficheiro, peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^The USB transport, rather than a manually entered IP, attributes this capture/,
    t(
      "La captura se atribuye al móvil elegido porque llega por su conexión USB, no por una IP escrita a mano.",
      "The capture is attributed to the selected phone because it arrives over its USB connection, not from a typed IP address.",
      "La capture est attribuée au téléphone choisi parce qu’elle arrive par sa connexion USB, et non par une adresse IP saisie à la main.",
      "Die Aufzeichnung wird dem gewählten Telefon zugeordnet, weil sie über seine USB-Verbindung kommt, nicht über eine eingetippte IP-Adresse.",
      "La cattura è attribuita al telefono scelto perché arriva dalla sua connessione USB, non da un indirizzo IP digitato a mano.",
      "A captura é atribuída ao telemóvel escolhido porque chega pela sua ligação USB, não por um endereço IP escrito à mão.",
    ),
  ],
  [
    /^PCAP source and phone IP were explicitly confirmed by the operator/,
    t(
      "La persona confirmó el origen de la captura y la IP del móvil; ese origen no se puede comprobar por separado.",
      "The person confirmed the capture's origin and the phone's IP address; that origin cannot be checked independently.",
      "La personne a confirmé l’origine de la capture et l’adresse IP du téléphone ; cette origine ne peut pas être vérifiée séparément.",
      "Die Person hat die Herkunft der Aufzeichnung und die IP-Adresse des Telefons bestätigt; diese Herkunft lässt sich nicht unabhängig prüfen.",
      "La persona ha confermato l’origine della cattura e l’indirizzo IP del telefono; tale origine non può essere verificata in modo indipendente.",
      "A pessoa confirmou a origem da captura e o endereço IP do telemóvel; essa origem não pode ser verificada de forma independente.",
    ),
  ],
  [
    /^Published (\d+) years ago: the domain or address may belong to someone else today/,
    t(
      "Publicado hace {0} años: hoy el dominio o la dirección pueden ser de otra persona. Una coincidencia en mensajes o historial antiguos sí apunta a aquella época.",
      "Published {0} years ago: the domain or address may belong to someone else today. A match in old messages or history still points to that time.",
      "Publié il y a {0} ans : le domaine ou l’adresse peut appartenir à quelqu’un d’autre aujourd’hui. Une correspondance dans d’anciens messages ou historiques renvoie toutefois à cette époque.",
      "Vor {0} Jahren veröffentlicht: Die Domain oder Adresse kann heute jemand anderem gehören. Ein Treffer in alten Nachrichten oder im Verlauf verweist dennoch auf jene Zeit.",
      "Pubblicato {0} anni fa: oggi il dominio o l’indirizzo potrebbero appartenere a qualcun altro. Una corrispondenza in vecchi messaggi o cronologie rimanda comunque a quel periodo.",
      "Publicado há {0} anos: hoje o domínio ou o endereço podem pertencer a outra pessoa. Uma correspondência em mensagens ou histórico antigos continua a apontar para essa época.",
    ),
  ],
  [
    /^Apple sends this notification when it detects an attack by mercenary spyware/,
    t(
      "Apple envía este aviso cuando detecta un ataque con spyware mercenario contra el móvil. Apple no explica cómo lo detectó ni si el ataque tuvo éxito.",
      "Apple sends this notice when it detects an attack by mercenary spyware against the phone. Apple does not say how it found it or whether the attack succeeded.",
      "Apple envoie cet avis lorsqu’elle détecte une attaque par logiciel espion mercenaire contre le téléphone. Apple n’explique pas comment elle l’a détectée ni si l’attaque a réussi.",
      "Apple sendet diesen Hinweis, wenn es einen Angriff mit Söldner-Spyware auf das Telefon erkennt. Apple erklärt nicht, wie es ihn erkannt hat oder ob der Angriff erfolgreich war.",
      "Apple invia questo avviso quando rileva un attacco con spyware mercenario contro il telefono. Apple non spiega come l’ha rilevato né se l’attacco è riuscito.",
      "A Apple envia este aviso quando deteta um ataque com spyware mercenário contra o telemóvel. A Apple não explica como o detetou nem se o ataque teve êxito.",
    ),
  ],
  [
    /^Follow the steps in Apple's message, turn on Lockdown Mode/,
    t(
      "Sigue los pasos del mensaje de Apple, activa el Modo de aislamiento y pide ayuda experta cuanto antes. No restablezcas el móvil antes de que lo vea un experto.",
      "Follow the steps in Apple’s message, turn on Lockdown Mode and ask for expert help right away. Do not reset the phone before an expert has seen it.",
      "Suivez les étapes du message d’Apple, activez le mode Isolement et demandez sans attendre l’aide d’un expert. Ne réinitialisez pas le téléphone avant qu’un expert l’ait examiné.",
      "Folgen Sie den Schritten in Apples Nachricht, aktivieren Sie den Blockierungsmodus und holen Sie sofort fachkundige Hilfe. Setzen Sie das Telefon nicht zurück, bevor eine Fachperson es gesehen hat.",
      "Segui i passaggi del messaggio di Apple, attiva la modalità di isolamento e chiedi subito l’aiuto di un esperto. Non ripristinare il telefono prima che lo abbia visto un esperto.",
      "Siga os passos da mensagem da Apple, ative o Modo de Isolamento e peça ajuda especializada de imediato. Não reponha o telemóvel antes de um especialista o ver.",
    ),
  ],
  [
    /^Review point: spyware without servers of its own often reports to such hosts/,
    t(
      "Punto a revisar: el spyware que no tiene servidores propios suele enviar sus datos a este tipo de servicios. Pocas apps normales los usan, aunque algunos servicios domésticos y de juegos sí.",
      "Point to review: spyware without servers of its own often reports to such services. Few ordinary apps use them, though some home and gaming services do.",
      "Point à vérifier : les logiciels espions sans serveurs propres envoient souvent leurs données à ce type de service. Peu d’applications ordinaires les utilisent, même si certains services domestiques et de jeu le font.",
      "Zu prüfender Punkt: Spyware ohne eigene Server meldet sich oft bei solchen Diensten. Nur wenige gewöhnliche Apps nutzen sie, einige Heim- und Spieledienste allerdings schon.",
      "Punto da verificare: lo spyware senza server propri invia spesso i dati a servizi di questo tipo. Poche app comuni li usano, anche se alcuni servizi domestici e di gioco sì.",
      "Ponto a rever: o spyware sem servidores próprios envia muitas vezes os dados para este tipo de serviço. Poucas apps comuns os usam, embora alguns serviços domésticos e de jogos o façam.",
    ),
  ],
  [
    /^Find which app uses this host\./,
    t(
      "Averigua qué app usa este servidor. Si no la reconoces, pide a un experto que revise el móvil.",
      "Find out which app uses this server. If you do not recognise it, ask an expert to review the phone.",
      "Identifiez l’application qui utilise ce serveur. Si vous ne la reconnaissez pas, faites examiner le téléphone par un expert.",
      "Finden Sie heraus, welche App diesen Server nutzt. Wenn Sie sie nicht kennen, lassen Sie das Telefon von einer Fachperson prüfen.",
      "Scopri quale app usa questo server. Se non la riconosci, fai esaminare il telefono da un esperto.",
      "Descubra que app usa este servidor. Se não a reconhecer, peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Captured for at least 120 seconds, and while the copy ran up to 2 hours/,
    t(
      "La red se observó al menos 120 segundos, y mientras duró la copia hasta 2 horas, por el servicio USB autorizado del móvil. Es una observación limitada, no una vigilancia continua ni una prueba de que no haya espionaje.",
      "The network was observed for at least 120 seconds, and while the copy ran up to 2 hours, through the phone’s authorised USB service. It is a limited observation, not continuous monitoring or proof that there is no surveillance.",
      "Le réseau a été observé au moins 120 secondes, et jusqu’à 2 heures tant que la copie durait, via le service USB autorisé du téléphone. C’est une observation limitée, pas une surveillance continue ni la preuve d’une absence d’espionnage.",
      "Das Netzwerk wurde mindestens 120 Sekunden und während der Kopie bis zu 2 Stunden über den autorisierten USB-Dienst beobachtet. Das ist eine begrenzte Beobachtung, keine Dauerüberwachung und kein Beweis, dass keine Überwachung stattfindet.",
      "La rete è stata osservata almeno 120 secondi, e fino a 2 ore mentre durava la copia, tramite il servizio USB autorizzato del telefono. È un’osservazione limitata, non un monitoraggio continuo né una prova di assenza di sorveglianza.",
      "A rede foi observada pelo menos 120 segundos, e até 2 horas enquanto durou a cópia, através do serviço USB autorizado do telemóvel. É uma observação limitada, não uma monitorização contínua nem prova de que não há vigilância.",
    ),
  ],
  [
    /^The phone sent and received nothing while its network was observed/,
    t(
      "El móvil no envió ni recibió nada mientras se observaba su red, así que la comprobación de red no podía mostrar una amenaza. Conéctalo a wifi o a datos móviles y vuelve a analizarlo para incluirla.",
      "The phone sent and received nothing while its network was observed, so the network check could not show a threat. Connect it to Wi-Fi or mobile data and scan again to include it.",
      "Le téléphone n’a rien envoyé ni reçu pendant l’observation de son réseau : la vérification réseau ne pouvait donc pas révéler de menace. Connectez-le au Wi-Fi ou aux données mobiles et relancez l’analyse pour l’inclure.",
      "Das Gerät hat während der Netzwerkbeobachtung nichts gesendet oder empfangen, daher konnte die Netzwerkprüfung keine Bedrohung zeigen. Verbinde es mit WLAN oder mobilen Daten und scanne erneut, um sie einzuschließen.",
      "Il telefono non ha inviato né ricevuto nulla mentre se ne osservava la rete, quindi il controllo di rete non poteva mostrare una minaccia. Collegalo al Wi-Fi o ai dati mobili e ripeti l’analisi per includerlo.",
      "O telemóvel não enviou nem recebeu nada enquanto a rede era observada, por isso a verificação da rede não podia mostrar uma ameaça. Liga-o ao Wi-Fi ou aos dados móveis e analisa de novo para a incluir.",
    ),
  ],
  [
    /^Network coverage is partial: the observation did not reach 120 seconds/,
    t(
      "La cobertura de red es parcial: la observación no llegó a 120 segundos o no se pudo verificar. Se analiza el tráfico capturado sin suponer que la observación fue completa.",
      "Network coverage is partial: the observation did not reach 120 seconds or could not be verified. The captured traffic is analysed without assuming a complete observation.",
      "La couverture réseau est partielle : l’observation n’a pas atteint 120 secondes ou n’a pas pu être vérifiée. Le trafic capturé est analysé sans supposer une observation complète.",
      "Die Netzwerkabdeckung ist unvollständig: Die Beobachtung erreichte keine 120 Sekunden oder ließ sich nicht prüfen. Der erfasste Verkehr wird ohne Annahme einer vollständigen Beobachtung analysiert.",
      "La copertura di rete è parziale: l’osservazione non ha raggiunto 120 secondi o non è verificabile. Il traffico catturato è analizzato senza supporre un’osservazione completa.",
      "A cobertura da rede é parcial: a observação não chegou a 120 segundos ou não pôde ser verificada. O tráfego capturado é analisado sem assumir uma observação completa.",
    ),
  ],
  [
    /^IP endpoints, DNS questions and answers, TLS server names and HTTP hosts are decoded/,
    t(
      "Se leen las direcciones IP, las consultas y respuestas DNS, los nombres de servidor de las conexiones cifradas y los hosts HTTP. QUIC (HTTP/3) y el Client Hello cifrado ocultan el nombre del servidor, y el DNS cifrado, los túneles y los paquetes perdidos reducen la cobertura.",
      "IP addresses, DNS questions and answers, the server names of encrypted connections and HTTP hosts are read. QUIC (HTTP/3) and encrypted Client Hello hide the server name, and encrypted DNS, tunnels and lost packets reduce coverage.",
      "Les adresses IP, les requêtes et réponses DNS, les noms de serveur des connexions chiffrées et les hôtes HTTP sont lus. QUIC (HTTP/3) et le Client Hello chiffré masquent le nom du serveur, et le DNS chiffré, les tunnels et les paquets perdus réduisent la couverture.",
      "Gelesen werden IP-Adressen, DNS-Anfragen und -Antworten, die Servernamen verschlüsselter Verbindungen und HTTP-Hosts. QUIC (HTTP/3) und verschlüsseltes Client Hello verbergen den Servernamen; verschlüsseltes DNS, Tunnel und verlorene Pakete verringern die Abdeckung.",
      "Vengono letti gli indirizzi IP, le richieste e risposte DNS, i nomi di server delle connessioni cifrate e gli host HTTP. QUIC (HTTP/3) e il Client Hello cifrato nascondono il nome del server, e DNS cifrato, tunnel e pacchetti persi riducono la copertura.",
      "São lidos os endereços IP, as consultas e respostas DNS, os nomes de servidor das ligações encriptadas e os anfitriões HTTP. O QUIC (HTTP/3) e o Client Hello encriptado ocultam o nome do servidor, e o DNS encriptado, os túneis e os pacotes perdidos reduzem a cobertura.",
    ),
  ],
  [
    /^Review point: the phone contacted this address at a steady pace/,
    t(
      "Punto a revisar: el móvil contactó con esta dirección a un ritmo constante sin buscar nunca un nombre para ella, algo que hace el spyware para no dejar dominios. Algunos servicios también se conectan por dirección.",
      "Point to review: the phone contacted this address at a steady pace without ever looking up a name for it, which spyware does to leave no domain behind. Some services also connect by address.",
      "Point à vérifier : le téléphone a contacté cette adresse à un rythme régulier sans jamais en chercher le nom, ce que fait un logiciel espion pour ne pas laisser de domaine. Certains services se connectent aussi par adresse.",
      "Zu prüfender Punkt: Das Gerät hat diese Adresse in festem Takt kontaktiert, ohne je einen Namen dafür abzufragen; so vermeidet Spyware Domains. Manche Dienste verbinden sich ebenfalls direkt per Adresse.",
      "Punto da verificare: il telefono ha contattato questo indirizzo a ritmo costante senza mai cercarne il nome, come fa lo spyware per non lasciare domini. Anche alcuni servizi si collegano per indirizzo.",
      "Ponto a rever: o telemóvel contactou este endereço a um ritmo constante sem nunca procurar um nome para ele, o que o spyware faz para não deixar domínios. Alguns serviços também se ligam por endereço.",
    ),
  ],
  [
    /^If you do not recognise this destination, find which app uses it/,
    t(
      "Si no reconoces este destino, averigua qué app lo usa y pide a un experto que revise el móvil.",
      "If you do not recognise this destination, find which app uses it and ask an expert to review the phone.",
      "Si vous ne reconnaissez pas cette destination, trouvez quelle application l’utilise et faites examiner le téléphone par un expert.",
      "Wenn Sie dieses Ziel nicht kennen, finden Sie heraus, welche App es nutzt, und lassen Sie das Gerät von einer Fachperson prüfen.",
      "Se non riconosci questa destinazione, scopri quale app la usa e fai controllare il telefono da un esperto.",
      "Se não reconhece este destino, descubra que app o usa e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Review point: spyware sends what it collects in the background/,
    t(
      "Punto a revisar: el spyware envía lo que recoge en segundo plano, pero las copias de seguridad y la sincronización también. El móvil lo cuenta desde la última vez que se reiniciaron sus estadísticas de uso.",
      "Point to review: spyware sends what it collects in the background, but backups and sync do too. The phone counts this since its usage statistics were last reset.",
      "Point à vérifier : un logiciel espion envoie ce qu’il collecte en arrière-plan, mais les sauvegardes et la synchronisation aussi. Le téléphone compte cela depuis la dernière remise à zéro de ses statistiques d’utilisation.",
      "Zu prüfender Punkt: Spyware sendet Gesammeltes im Hintergrund, aber auch Backups und Synchronisierung tun das. Das Gerät zählt seit dem letzten Zurücksetzen seiner Nutzungsstatistik.",
      "Punto da verificare: lo spyware invia in background ciò che raccoglie, ma lo fanno anche backup e sincronizzazione. Il telefono lo conta dall’ultimo azzeramento delle statistiche di utilizzo.",
      "Ponto a rever: o spyware envia o que recolhe em segundo plano, mas as cópias de segurança e a sincronização também. O telemóvel conta isto desde a última vez que as estatísticas de utilização foram repostas.",
    ),
  ],
  [
    /^If you do not recognise this app or why it sends so much/,
    t(
      "Si no reconoces esta app o por qué envía tanto, desinstálala y pide a un experto que revise el móvil.",
      "If you do not recognise this app or why it sends so much, uninstall it and ask an expert to review the phone.",
      "Si vous ne reconnaissez pas cette application ou pourquoi elle envoie autant, désinstallez-la et faites examiner le téléphone par un expert.",
      "Wenn Sie diese App nicht kennen oder nicht wissen, warum sie so viel sendet, deinstallieren Sie sie und lassen Sie das Gerät von einer Fachperson prüfen.",
      "Se non riconosci questa app o perché invia così tanto, disinstallala e fai controllare il telefono da un esperto.",
      "Se não reconhece esta app ou porque envia tanto, desinstale-a e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Review point: the phone looked up a domain that imitates a trusted brand/,
    t(
      "Punto a revisar: el móvil consultó un dominio que imita a una marca de confianza. El phishing y el spyware usan nombres así, pero una consulta no muestra qué se envió.",
      "Point to review: the phone looked up a domain that imitates a trusted brand. Phishing and spyware use such names, but a lookup alone does not show what was sent.",
      "Point à vérifier : le téléphone a consulté un domaine qui imite une marque de confiance. Le hameçonnage et les logiciels espions utilisent de tels noms, mais une requête ne montre pas ce qui a été envoyé.",
      "Zu prüfender Punkt: Das Gerät hat eine Domain abgefragt, die eine vertrauenswürdige Marke nachahmt. Phishing und Spyware nutzen solche Namen, aber eine Abfrage zeigt nicht, was gesendet wurde.",
      "Punto da verificare: il telefono ha cercato un dominio che imita un marchio affidabile. Phishing e spyware usano nomi simili, ma una ricerca non mostra cosa è stato inviato.",
      "Ponto a rever: o telemóvel consultou um domínio que imita uma marca de confiança. O phishing e o spyware usam nomes assim, mas uma consulta não mostra o que foi enviado.",
    ),
  ],
  [
    /^Find which app or link led to this domain/,
    t(
      "Averigua qué app o enlace llevó a este dominio. Si no lo reconoces, pide a un experto que revise el móvil.",
      "Find which app or link led to this domain. If you do not recognise it, ask an expert to review the phone.",
      "Trouvez quelle application ou quel lien a mené à ce domaine. Si vous ne le reconnaissez pas, faites examiner le téléphone par un expert.",
      "Finden Sie heraus, welche App oder welcher Link zu dieser Domain führte. Wenn Sie sie nicht kennen, lassen Sie das Gerät von einer Fachperson prüfen.",
      "Scopri quale app o link ha portato a questo dominio. Se non lo riconosci, fai controllare il telefono da un esperto.",
      "Descubra que app ou ligação levou a este domínio. Se não o reconhece, peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^In sequence with (\S+) \(([^)]*)\): a sign in Messages followed by code that iOS does not run, the order of a zero-click attack\./,
    t(
      "En secuencia con {0} ({1}): una señal en Mensajes seguida de código que iOS no ejecuta, el orden de un ataque sin clic. No se ha aumentado la gravedad ni la confianza.",
      "In sequence with {0} ({1}): a sign in Messages followed by code that iOS does not run, the order of a zero-click attack. Severity and confidence were not increased.",
      "En séquence avec {0} ({1}) : un signe dans Messages suivi de code qu’iOS n’exécute pas, l’ordre d’une attaque sans clic. La gravité et la confiance n’ont pas été augmentées.",
      "Im Ablauf mit {0} ({1}): ein Hinweis in Nachrichten, gefolgt von Code, den iOS nicht ausführt – die Reihenfolge eines Zero-Click-Angriffs. Schweregrad und Vertrauen wurden nicht erhöht.",
      "In sequenza con {0} ({1}): un segnale in Messaggi seguito da codice che iOS non esegue, l’ordine di un attacco zero-click. Gravità e affidabilità non sono state aumentate.",
      "Em sequência com {0} ({1}): um sinal nas Mensagens seguido de código que o iOS não executa, a ordem de um ataque sem clique. A gravidade e a confiança não foram aumentadas.",
    ),
  ],
  [
    /^Related network evidence (\S+) matches the same signed indicator within five minutes\./,
    t(
      "La evidencia de red {0} coincide con el mismo indicador firmado en menos de cinco minutos. No se verifica la precisión del reloj; esta relación no confirma una infección.",
      "Related network evidence {0} matches the same signed indicator within five minutes. Clock accuracy is not verified; this link does not confirm an infection.",
      "L’élément réseau {0} correspond au même indicateur signé à moins de cinq minutes d’écart. La précision de l’horloge n’est pas vérifiée ; ce lien ne confirme pas une infection.",
      "Der Netzwerkhinweis {0} passt innerhalb von fünf Minuten zum selben signierten Indikator. Die Uhrzeit wird nicht geprüft; dieser Zusammenhang bestätigt keine Infektion.",
      "L’elemento di rete {0} corrisponde allo stesso indicatore firmato entro cinque minuti. La precisione dell’orologio non è verificata; questo legame non conferma un’infezione.",
      "O vestígio de rede {0} corresponde ao mesmo indicador assinado em menos de cinco minutos. A precisão do relógio não é verificada; esta relação não confirma uma infeção.",
    ),
  ],
  [
    /^Related forensic event (\S+) matches the same signed indicator within five minutes\./,
    t(
      "El evento del móvil {0} coincide con el mismo indicador firmado en menos de cinco minutos. No se ha aumentado la gravedad ni la confianza.",
      "Related phone event {0} matches the same signed indicator within five minutes. Severity and confidence were not increased.",
      "L’événement du téléphone {0} correspond au même indicateur signé à moins de cinq minutes d’écart. La gravité et la confiance n’ont pas été augmentées.",
      "Das Telefonereignis {0} passt innerhalb von fünf Minuten zum selben signierten Indikator. Schweregrad und Vertrauen wurden nicht erhöht.",
      "L’evento del telefono {0} corrisponde allo stesso indicatore firmato entro cinque minuti. Gravità e affidabilità non sono state aumentate.",
      "O evento do telemóvel {0} corresponde ao mesmo indicador assinado em menos de cinco minutos. A gravidade e a confiança não foram aumentadas.",
    ),
  ],
  [
    /^Matched as a subdomain of the published domain (.+), which its registrant controls\.$/,
    t(
      "Coincide como subdominio del dominio publicado {0}, que controla quien lo registró.",
      "Matched as a subdomain of the published domain {0}, which its registrant controls.",
      "Correspondance en tant que sous-domaine du domaine publié {0}, contrôlé par son titulaire.",
      "Als Subdomain der veröffentlichten Domain {0} erkannt, die ihr Inhaber kontrolliert.",
      "Corrisponde come sottodominio del dominio pubblicato {0}, controllato da chi lo ha registrato.",
      "Corresponde como subdomínio do domínio publicado {0}, controlado por quem o registou.",
    ),
  ],
  [
    /^Only authorized, accessible artifacts were checked\./,
    t(
      "Solo se revisaron los datos autorizados y accesibles. No encontrar indicios no garantiza que el móvil sea seguro, y una coincidencia no confirma una infección.",
      "Only authorised, accessible data was checked. Finding nothing does not guarantee the phone is safe, and a match does not confirm an infection.",
      "Seules les données autorisées et accessibles ont été vérifiées. Ne rien trouver ne garantit pas que le téléphone est sûr, et une correspondance ne confirme pas une infection.",
      "Nur autorisierte, zugängliche Daten wurden geprüft. Kein Fund garantiert keine Sicherheit, und ein Treffer bestätigt keine Infektion.",
      "Sono stati controllati solo i dati autorizzati e accessibili. Non trovare nulla non garantisce che il telefono sia sicuro, e una corrispondenza non conferma un’infezione.",
      "Só foram verificados os dados autorizados e acessíveis. Não encontrar nada não garante que o telemóvel esteja seguro, e uma correspondência não confirma uma infeção.",
    ),
  ],
  [
    /^If you did not modify this phone yourself, ask an expert to review it before using it for sensitive conversations/,
    t(
      "Si no modificaste tú este móvil, pide a un experto que lo revise antes de usarlo para conversaciones delicadas: un sistema modificado pierde protecciones que frenan el spyware.",
      "If you did not modify this phone yourself, ask an expert to review it before using it for sensitive conversations: a modified system loses protections that stop spyware.",
      "Si vous n’avez pas modifié vous-même ce téléphone, faites-le examiner par un expert avant de l’utiliser pour des échanges sensibles : un système modifié perd des protections qui freinent les logiciels espions.",
      "Wenn Sie dieses Telefon nicht selbst verändert haben, lassen Sie es von einer Fachperson prüfen, bevor Sie es für vertrauliche Gespräche nutzen: Ein verändertes System verliert Schutzmechanismen, die Spyware bremsen.",
      "Se non hai modificato tu questo telefono, fallo controllare da un esperto prima di usarlo per conversazioni delicate: un sistema modificato perde protezioni che fermano lo spyware.",
      "Se não modificou este telemóvel, peça a um especialista que o reveja antes de o usar para conversas sensíveis: um sistema modificado perde proteções que travam o spyware.",
    ),
  ],
  [
    /^Review point: jailbreaking an iPhone/,
    t(
      "Punto a revisar: a veces es el propio dueño quien hace el jailbreak al iPhone. Aun así, elimina las protecciones que frenan al spyware y le permite esconderse de análisis como este.",
      "Point to review: owners sometimes jailbreak their own iPhone. It still removes the protections that keep spyware out and lets it hide from scans like this one.",
      "Point à vérifier : il arrive que le propriétaire jailbreake lui-même son iPhone. Cela supprime pourtant les protections contre les logiciels espions et leur permet de se cacher d’analyses comme celle-ci.",
      "Zu prüfender Punkt: Manchmal jailbreakt der Besitzer sein iPhone selbst. Dennoch entfallen damit Schutzmechanismen gegen Spyware, die sich so vor Analysen wie dieser verbergen kann.",
      "Punto da verificare: a volte è il proprietario a fare il jailbreak dell’iPhone. Ciò rimuove comunque le protezioni contro lo spyware e gli permette di nascondersi da analisi come questa.",
      "Ponto a rever: às vezes é o próprio dono que faz jailbreak ao iPhone. Ainda assim, isso remove as proteções contra spyware e permite-lhe esconder-se de análises como esta.",
    ),
  ],
  [
    /^Review point: rooting or unlocking a phone/,
    t(
      "Punto a revisar: a veces es el propio dueño quien rootea o desbloquea el móvil. Aun así, elimina las protecciones que frenan al spyware y le permite esconderse de análisis como este.",
      "Point to review: owners sometimes root or unlock their own phone. It still removes the protections that keep spyware out and lets it hide from scans like this one.",
      "Point à vérifier : il arrive que le propriétaire roote ou déverrouille lui-même son téléphone. Cela supprime pourtant les protections contre les logiciels espions et leur permet de se cacher d’analyses comme celle-ci.",
      "Zu prüfender Punkt: Manchmal rootet oder entsperrt der Besitzer sein Gerät selbst. Dennoch entfallen damit Schutzmechanismen gegen Spyware, die sich so vor Analysen wie dieser verbergen kann.",
      "Punto da verificare: a volte è il proprietario a fare il root o a sbloccare il telefono. Ciò rimuove comunque le protezioni contro lo spyware e gli permette di nascondersi da analisi come questa.",
      "Ponto a rever: às vezes é o próprio dono que faz root ou desbloqueia o telemóvel. Ainda assim, isso remove as proteções contra spyware e permite-lhe esconder-se de análises como esta.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this app/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra esta app, pero combina ocultarse con funciones de vigilancia, como hacen el stalkerware y el spyware mercenario.",
      "Behavioural detection: no published indicator names this app, but it combines hiding with surveillance features, as stalkerware and mercenary spyware do.",
      "Détection comportementale : aucun indicateur publié ne cite cette application, mais elle combine dissimulation et fonctions de surveillance, comme les stalkerwares et les logiciels espions mercenaires.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diese App, doch sie verbindet Verstecken mit Überwachungsfunktionen, wie Stalkerware und Söldner-Spyware.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questa app, ma unisce occultamento e funzioni di sorveglianza, come lo stalkerware e lo spyware mercenario.",
      "Deteção por comportamento: nenhum indicador publicado nomeia esta app, mas ela junta esconder-se a funções de vigilância, como o stalkerware e o spyware mercenário.",
    ),
  ],
  [
    /^Parental-control, anti-theft and device-management tools/,
    t(
      "Las apps de control parental, antirrobo o gestión de dispositivos pueden comportarse igual si el dueño las instala a sabiendas.",
      "Parental control, anti-theft and device management apps can behave the same way when the owner installs them knowingly.",
      "Les applications de contrôle parental, antivol ou de gestion d’appareils peuvent se comporter de la même façon si le propriétaire les installe en connaissance de cause.",
      "Kinderschutz-, Diebstahlschutz- und Geräteverwaltungs-Apps können sich genauso verhalten, wenn der Besitzer sie bewusst installiert.",
      "Le app di controllo parentale, antifurto o gestione dei dispositivi possono comportarsi allo stesso modo se il proprietario le installa consapevolmente.",
      "As apps de controlo parental, antirroubo ou gestão de dispositivos podem comportar-se da mesma forma se o dono as instalar de propósito.",
    ),
  ],
  [
    /^If you did not install this app yourself, do not uninstall it yet/,
    t(
      "Si no instalaste tú esta app, no la desinstales todavía: conserva el informe, aleja el móvil de conversaciones sensibles y contacta con un especialista en respuesta a incidentes o una organización de apoyo a personas vigiladas.",
      "If you did not install this app yourself, do not uninstall it yet: keep the report, keep the phone away from sensitive conversations and contact an incident responder or an organisation that supports people under surveillance.",
      "Si vous n’avez pas installé cette application vous-même, ne la désinstallez pas encore : conservez le rapport, éloignez le téléphone des conversations sensibles et contactez un spécialiste de la réponse aux incidents ou une association d’aide aux personnes surveillées.",
      "Wenn Sie diese App nicht selbst installiert haben, deinstallieren Sie sie noch nicht: Bewahren Sie den Bericht auf, halten Sie das Gerät von vertraulichen Gesprächen fern und wenden Sie sich an Fachleute für Vorfallsreaktion oder eine Hilfsorganisation für Überwachte.",
      "Se non hai installato tu questa app, non disinstallarla ancora: conserva il rapporto, tieni il telefono lontano da conversazioni sensibili e contatta uno specialista di risposta agli incidenti o un’organizzazione di supporto alle persone sorvegliate.",
      "Se não instalou esta app, não a desinstale ainda: guarde o relatório, afaste o telemóvel de conversas sensíveis e contacte um especialista em resposta a incidentes ou uma organização de apoio a pessoas vigiadas.",
    ),
  ],
  [
    /^Review point: these capabilities are needed by some legitimate apps/,
    t(
      "Punto a revisar: algunas apps legítimas necesitan estos accesos (gestores de contraseñas, herramientas de accesibilidad, apps de relojes, suites de seguridad). Por sí solos no indican una infección.",
      "Point to review: some legitimate apps need this access (password managers, accessibility tools, smartwatch apps, security suites). On its own it is not a sign of infection.",
      "Point à vérifier : certaines applications légitimes ont besoin de ces accès (gestionnaires de mots de passe, outils d’accessibilité, applications de montre, suites de sécurité). À eux seuls, ils n’indiquent pas une infection.",
      "Zu prüfender Punkt: Manche seriösen Apps brauchen diese Zugriffe (Passwortmanager, Bedienungshilfen, Smartwatch-Apps, Sicherheitssuiten). Für sich allein sind sie kein Hinweis auf eine Infektion.",
      "Punto da verificare: alcune app legittime hanno bisogno di questi accessi (gestori di password, strumenti di accessibilità, app per smartwatch, suite di sicurezza). Da soli non indicano un’infezione.",
      "Ponto a rever: algumas apps legítimas precisam destes acessos (gestores de palavras-passe, ferramentas de acessibilidade, apps de relógio, suites de segurança). Por si só não indicam uma infeção.",
    ),
  ],
  [
    /^Check that you recognise this app and installed it yourself/,
    t(
      "Comprueba que reconoces esta app y que la instalaste tú. Si no, quítale los accesos especiales en Ajustes y pide la revisión de un experto.",
      "Check that you recognise this app and installed it yourself. If not, remove its special access in Settings and ask an expert to review it.",
      "Vérifiez que vous reconnaissez cette application et que vous l’avez installée vous-même. Sinon, retirez ses accès spéciaux dans les Réglages et faites-la examiner par un expert.",
      "Prüfen Sie, ob Sie diese App kennen und selbst installiert haben. Wenn nicht, entziehen Sie ihr in den Einstellungen die Sonderzugriffe und lassen Sie sie prüfen.",
      "Verifica di riconoscere questa app e di averla installata tu. In caso contrario, revocale gli accessi speciali nelle Impostazioni e falla esaminare da un esperto.",
      "Confirme que reconhece esta app e que foi instalada por si. Se não, retire-lhe os acessos especiais nas Definições e peça a um especialista que a reveja.",
    ),
  ],
  [
    /^Review point: the domain imitates a trusted brand/,
    t(
      "Punto a revisar: el dominio imita una marca de confianza, es una dirección IP o está en un servicio gratuito que oculta quién lo controla. El spyware y el phishing suelen llegar así, pero esto no demuestra que se abriera el enlace ni que se instalara nada.",
      "Point to review: the domain imitates a trusted brand, is a bare address or is on a free service that hides who runs it. Spyware and phishing often arrive this way, but this does not show the link was opened or anything installed.",
      "Point à vérifier : le domaine imite une marque de confiance, est une adresse IP ou se trouve sur un service gratuit qui cache qui le gère. Les logiciels espions et le phishing arrivent souvent ainsi, mais cela ne prouve pas que le lien a été ouvert ni que quelque chose a été installé.",
      "Zu prüfender Punkt: Die Domain ahmt eine vertrauenswürdige Marke nach, ist eine reine IP-Adresse oder liegt bei einem kostenlosen Dienst, der verbirgt, wer sie betreibt. Spyware und Phishing kommen oft so, doch das zeigt nicht, dass der Link geöffnet oder etwas installiert wurde.",
      "Punto da verificare: il dominio imita un marchio affidabile, è un indirizzo IP o si trova su un servizio gratuito che nasconde chi lo gestisce. Spyware e phishing arrivano spesso così, ma ciò non dimostra che il link sia stato aperto o che sia stato installato qualcosa.",
      "Ponto a rever: o domínio imita uma marca de confiança, é um endereço IP ou está num serviço gratuito que esconde quem o gere. O spyware e o phishing chegam muitas vezes assim, mas isto não mostra que a ligação foi aberta nem que algo foi instalado.",
    ),
  ],
  [
    /^Do not open the link\./,
    t(
      "No abras el enlace. Si ya lo abriste, anota cuándo, deja el móvil como está y pide a un experto que lo revise: la fecha le ayuda a buscar rastros.",
      "Do not open the link. If you already opened it, note when, leave the phone as it is and ask an expert to review it: the date helps them look for traces.",
      "N’ouvrez pas le lien. Si vous l’avez déjà ouvert, notez quand, laissez le téléphone en l’état et faites-le examiner par un expert : la date l’aide à chercher des traces.",
      "Öffnen Sie den Link nicht. Falls Sie ihn schon geöffnet haben, notieren Sie den Zeitpunkt, lassen Sie das Gerät unverändert und lassen Sie es prüfen: Das Datum hilft bei der Spurensuche.",
      "Non aprire il link. Se l’hai già aperto, annota quando, lascia il telefono com’è e fallo esaminare da un esperto: la data aiuta a cercare tracce.",
      "Não abra a ligação. Se já a abriu, anote quando, deixe o telemóvel como está e peça a um especialista que o reveja: a data ajuda a procurar vestígios.",
    ),
  ],
  [
    /^Review point: schools, employers and some VPN or filtering apps/,
    t(
      "Punto a revisar: colegios, empresas y algunas apps de VPN o filtrado instalan estos perfiles a propósito. El stalkerware y los ataques dirigidos también los usan para leer el tráfico o controlar el móvil.",
      "Point to review: schools, employers and some VPN or filtering apps install such profiles on purpose. Stalkerware and targeted attacks also use them to read traffic or control the phone.",
      "Point à vérifier : écoles, employeurs et certaines applications de VPN ou de filtrage installent ces profils volontairement. Les stalkerwares et les attaques ciblées s’en servent aussi pour lire le trafic ou contrôler le téléphone.",
      "Zu prüfender Punkt: Schulen, Arbeitgeber und manche VPN- oder Filter-Apps installieren solche Profile bewusst. Stalkerware und gezielte Angriffe nutzen sie ebenfalls, um Verkehr mitzulesen oder das Gerät zu steuern.",
      "Punto da verificare: scuole, aziende e alcune app di VPN o filtraggio installano questi profili di proposito. Anche lo stalkerware e gli attacchi mirati li usano per leggere il traffico o controllare il telefono.",
      "Ponto a rever: escolas, empresas e algumas apps de VPN ou filtragem instalam estes perfis de propósito. O stalkerware e os ataques dirigidos também os usam para ler o tráfego ou controlar o telemóvel.",
    ),
  ],
  [
    /^If you do not recognise this profile, remove it/,
    t(
      "Si no reconoces este perfil, elimínalo en Ajustes > General > VPN y gestión de dispositivos y pide a un experto que revise el móvil.",
      "If you do not recognise this profile, remove it in Settings > General > VPN & Device Management and ask an expert to review the phone.",
      "Si vous ne reconnaissez pas ce profil, supprimez-le dans Réglages > Général > VPN et gestion de l’appareil et faites examiner le téléphone par un expert.",
      "Wenn Sie dieses Profil nicht kennen, entfernen Sie es unter Einstellungen > Allgemein > VPN und Geräteverwaltung und lassen Sie das Gerät prüfen.",
      "Se non riconosci questo profilo, rimuovilo in Impostazioni > Generali > VPN e gestione dispositivi e fai esaminare il telefono da un esperto.",
      "Se não reconhece este perfil, remova-o em Definições > Geral > VPN e gestão de dispositivos e peça a um especialista que reveja o telemóvel.",
    ),
  ],
  [
    /^Behavioural detection: no published indicator names this process\. Pegasus ran/,
    t(
      "Detección por comportamiento: ningún indicador publicado nombra este proceso. Pegasus se ejecutó desde carpetas así, y las herramientas de jailbreak también pueden hacerlo. Un iPhone con jailbreak pierde además las protecciones que frenan al spyware.",
      "Behavioural detection: no published indicator names this process. Pegasus ran from such folders, and jailbreak tools can too. A jailbroken iPhone also loses the protections that keep spyware out.",
      "Détection comportementale : aucun indicateur publié ne cite ce processus. Pegasus s’exécutait depuis de tels dossiers, et les outils de jailbreak peuvent aussi le faire. Un iPhone jailbreaké perd en outre les protections contre les logiciels espions.",
      "Verhaltenserkennung: Kein veröffentlichter Indikator nennt diesen Prozess. Pegasus lief aus solchen Ordnern, Jailbreak-Tools können das auch. Ein iPhone mit Jailbreak verliert zudem den Schutz vor Spyware.",
      "Rilevamento comportamentale: nessun indicatore pubblicato cita questo processo. Pegasus veniva eseguito da cartelle simili, e anche gli strumenti di jailbreak possono farlo. Un iPhone con jailbreak perde inoltre le protezioni contro lo spyware.",
      "Deteção por comportamento: nenhum indicador publicado nomeia este processo. O Pegasus executou-se a partir de pastas assim, e as ferramentas de jailbreak também o podem fazer. Um iPhone com jailbreak perde ainda as proteções contra spyware.",
    ),
  ],
  [
    /^Do not reset or update the phone yet/,
    t(
      "No restablezcas ni actualices el móvil todavía: conserva el informe y contacta con un especialista en respuesta a incidentes o una organización de apoyo a personas vigiladas. Reiniciar interrumpe la mayoría del spyware mercenario, pero no elimina la forma de volver a infectar.",
      "Do not reset or update the phone yet: keep the report and contact an incident responder or an organisation that supports people under surveillance. Restarting interrupts most mercenary spyware but does not remove the way back in.",
      "Ne réinitialisez ni ne mettez à jour le téléphone pour l’instant : conservez le rapport et contactez un spécialiste de la réponse aux incidents ou une association d’aide aux personnes surveillées. Un redémarrage interrompt la plupart des logiciels espions mercenaires, mais ne supprime pas le moyen de réinfection.",
      "Setzen Sie das Gerät noch nicht zurück und aktualisieren Sie es nicht: Bewahren Sie den Bericht auf und wenden Sie sich an Fachleute für Vorfallsreaktion oder eine Hilfsorganisation für Überwachte. Ein Neustart unterbricht die meiste Söldner-Spyware, beseitigt aber nicht den Weg zur erneuten Infektion.",
      "Non ripristinare né aggiornare ancora il telefono: conserva il rapporto e contatta uno specialista di risposta agli incidenti o un’organizzazione di supporto alle persone sorvegliate. Il riavvio interrompe la maggior parte dello spyware mercenario, ma non elimina il modo di reinfettarlo.",
      "Não reponha nem atualize o telemóvel ainda: guarde o relatório e contacte um especialista em resposta a incidentes ou uma organização de apoio a pessoas vigiadas. Reiniciar interrompe a maioria do spyware mercenário, mas não elimina a forma de voltar a infetar.",
    ),
  ],
  [
    /^Review point: new iOS versions may use folders/,
    t(
      "Punto a revisar: las versiones nuevas de iOS pueden usar carpetas que este análisis aún no conoce. Por sí solo no indica una infección.",
      "Point to review: new iOS versions may use folders this scan does not know yet. On its own it is not a sign of infection.",
      "Point à vérifier : les nouvelles versions d’iOS peuvent utiliser des dossiers que cette analyse ne connaît pas encore. À lui seul, ce n’est pas un signe d’infection.",
      "Zu prüfender Punkt: Neue iOS-Versionen können Ordner nutzen, die diese Analyse noch nicht kennt. Für sich allein ist das kein Hinweis auf eine Infektion.",
      "Punto da verificare: le nuove versioni di iOS possono usare cartelle che questa analisi non conosce ancora. Da solo non indica un’infezione.",
      "Ponto a rever: as versões novas do iOS podem usar pastas que esta análise ainda não conhece. Por si só não indica uma infeção.",
    ),
  ],
  [
    /^Ask an expert to review the process if you cannot identify it\.$/,
    t(
      "Si no sabes qué proceso es, pide a un experto que lo revise.",
      "If you cannot identify the process, ask an expert to review it.",
      "Si vous ne parvenez pas à identifier le processus, faites-le examiner par un expert.",
      "Wenn Sie den Prozess nicht zuordnen können, lassen Sie ihn prüfen.",
      "Se non riesci a identificare il processo, fallo esaminare da un esperto.",
      "Se não conseguir identificar o processo, peça a um especialista que o reveja.",
    ),
  ],
  [
    /^Review point: zero-click exploits such as FORCEDENTRY and BLASTPASS/,
    t(
      "Punto a revisar: ataques sin clic como FORCEDENTRY y BLASTPASS llegaron por estos servicios, y los intentos fallidos los hacen fallar. Un mensaje malformado pero inofensivo también puede hacerlo.",
      "Point to review: zero-click attacks such as FORCEDENTRY and BLASTPASS arrived through these services, and failed attempts crash them. A malformed but harmless message can crash them too.",
      "Point à vérifier : des attaques sans clic comme FORCEDENTRY et BLASTPASS sont passées par ces services, et les tentatives ratées les font planter. Un message mal formé mais inoffensif peut aussi le faire.",
      "Zu prüfender Punkt: Zero-Click-Angriffe wie FORCEDENTRY und BLASTPASS kamen über diese Dienste, und fehlgeschlagene Versuche bringen sie zum Absturz. Auch eine fehlerhafte, harmlose Nachricht kann das.",
      "Punto da verificare: attacchi zero-click come FORCEDENTRY e BLASTPASS sono arrivati da questi servizi, e i tentativi falliti li fanno arrestare. Anche un messaggio malformato ma innocuo può farlo.",
      "Ponto a rever: ataques sem clique como FORCEDENTRY e BLASTPASS chegaram por estes serviços, e as tentativas falhadas fazem-nos falhar. Uma mensagem malformada mas inofensiva também o pode fazer.",
    ),
  ],
  [
    /^Note who wrote to you around those times\./,
    t(
      "Anota quién te escribió en esos momentos. Si corres riesgo de vigilancia dirigida, activa el Modo de Aislamiento y pide a un experto que revise el móvil.",
      "Note who wrote to you around those times. If you are at risk of targeted surveillance, turn on Lockdown Mode and ask an expert to review the phone.",
      "Notez qui vous a écrit à ces moments-là. Si vous risquez une surveillance ciblée, activez le mode Isolement et faites examiner le téléphone par un expert.",
      "Notieren Sie, wer Ihnen zu diesen Zeiten geschrieben hat. Wenn Ihnen gezielte Überwachung droht, aktivieren Sie den Blockierungsmodus und lassen Sie das Gerät prüfen.",
      "Annota chi ti ha scritto in quei momenti. Se rischi una sorveglianza mirata, attiva la modalità di isolamento e fai esaminare il telefono da un esperto.",
      "Anote quem lhe escreveu nesses momentos. Se corre risco de vigilância dirigida, ative o Modo de Bloqueio e peça a um especialista que reveja o telemóvel.",
    ),
  ],
];

/** Phrases that Enigm composes into evidence lines, longest first. */
export const FRAGMENTS: Array<[string, T]> = [
  [
    "installs a certificate authority, which can decrypt secure connections once it is turned on in Certificate Trust Settings",
    t(
      "instala una autoridad de certificación, que puede descifrar las conexiones seguras si se activa en Ajustes de confianza de certificados",
      "installs a certificate authority, which can decrypt secure connections once it is turned on in Certificate Trust Settings",
      "installe une autorité de certification, qui peut déchiffrer les connexions sécurisées si elle est activée dans les réglages de confiance des certificats",
      "installiert eine Zertifizierungsstelle, die sichere Verbindungen entschlüsseln kann, sobald sie in den Einstellungen für Zertifikatsvertrauen aktiviert ist",
      "installa un’autorità di certificazione, che può decifrare le connessioni sicure se viene attivata nelle impostazioni di attendibilità dei certificati",
      "instala uma autoridade de certificação, que pode decifrar as ligações seguras se for ativada nas definições de confiança de certificados",
    ),
  ],
  [
    "installs a certificate, which can decrypt secure connections only if it is a certificate authority turned on in Certificate Trust Settings",
    t(
      "instala un certificado, que solo puede descifrar las conexiones seguras si es una autoridad de certificación activada en Ajustes de confianza de certificados",
      "installs a certificate, which can decrypt secure connections only if it is a certificate authority turned on in Certificate Trust Settings",
      "installe un certificat, qui ne peut déchiffrer les connexions sécurisées que s’il s’agit d’une autorité de certification activée dans les réglages de confiance des certificats",
      "installiert ein Zertifikat, das sichere Verbindungen nur entschlüsseln kann, wenn es eine in den Einstellungen für Zertifikatsvertrauen aktivierte Zertifizierungsstelle ist",
      "installa un certificato, che può decifrare le connessioni sicure solo se è un’autorità di certificazione attivata nelle impostazioni di attendibilità dei certificati",
      "instala um certificado, que só pode decifrar as ligações seguras se for uma autoridade de certificação ativada nas definições de confiança de certificados",
    ),
  ],
  [
    "enrols the iPhone in remote device management",
    t(
      "inscribe el iPhone en una gestión remota de dispositivos",
      "enrols the iPhone in remote device management",
      "inscrit l’iPhone dans une gestion à distance des appareils",
      "meldet das iPhone bei einer Fernverwaltung von Geräten an",
      "iscrive l’iPhone a una gestione remota dei dispositivi",
      "inscreve o iPhone numa gestão remota de dispositivos",
    ),
  ],
  [
    "routes app traffic through a VPN",
    t(
      "envía el tráfico de las apps por una VPN",
      "routes app traffic through a VPN",
      "fait passer le trafic des apps par un VPN",
      "leitet den Verkehr der Apps über ein VPN",
      "instrada il traffico delle app attraverso una VPN",
      "encaminha o tráfego das apps por uma VPN",
    ),
  ],
  [
    "routes traffic through a VPN",
    t(
      "envía el tráfico por una VPN",
      "routes traffic through a VPN",
      "fait passer le trafic par un VPN",
      "leitet den Verkehr über ein VPN",
      "instrada il traffico attraverso una VPN",
      "encaminha o tráfego por uma VPN",
    ),
  ],
  [
    "sends all web traffic through a proxy",
    t(
      "envía todo el tráfico web por un proxy",
      "sends all web traffic through a proxy",
      "fait passer tout le trafic web par un proxy",
      "leitet den gesamten Webverkehr über einen Proxy",
      "invia tutto il traffico web attraverso un proxy",
      "envia todo o tráfego web por um proxy",
    ),
  ],
  [
    "sets the DNS servers that resolve every address",
    t(
      "fija los servidores DNS que resuelven cada dirección",
      "sets the DNS servers that resolve every address",
      "définit les serveurs DNS qui résolvent chaque adresse",
      "legt die DNS-Server fest, die jede Adresse auflösen",
      "imposta i server DNS che risolvono ogni indirizzo",
      "define os servidores DNS que resolvem cada endereço",
    ),
  ],
  [
    "sends DNS lookups through an app",
    t(
      "envía las consultas DNS a través de una app",
      "sends DNS lookups through an app",
      "fait passer les requêtes DNS par une app",
      "leitet DNS-Anfragen über eine App",
      "invia le richieste DNS attraverso un’app",
      "envia as consultas DNS através de uma app",
    ),
  ],
  [
    "inspects web traffic with a content filter",
    t(
      "inspecciona el tráfico web con un filtro de contenido",
      "inspects web traffic with a content filter",
      "inspecte le trafic web avec un filtre de contenu",
      "prüft den Webverkehr mit einem Inhaltsfilter",
      "ispeziona il traffico web con un filtro dei contenuti",
      "inspeciona o tráfego web com um filtro de conteúdo",
    ),
  ],
  [
    "unnamed profile",
    t(
      "perfil sin nombre",
      "unnamed profile",
      "profil sans nom",
      "unbenanntes Profil",
      "profilo senza nome",
      "perfil sem nome",
    ),
  ],
  [
    "the system image holds native libraries in its framework folders, where Android keeps none",
    t(
      "la imagen del sistema tiene bibliotecas nativas en sus carpetas del framework, donde Android no guarda ninguna",
      "the system image holds native libraries in its framework folders, where Android keeps none",
      "l’image système contient des bibliothèques natives dans ses dossiers du framework, où Android n’en met aucune",
      "das Systemabbild enthält native Bibliotheken in seinen Framework-Ordnern, wo Android keine ablegt",
      "l’immagine di sistema contiene librerie native nelle cartelle del framework, dove Android non ne tiene nessuna",
      "a imagem do sistema tem bibliotecas nativas nas pastas do framework, onde o Android não guarda nenhuma",
    ),
  ],
  [
    ", as in firmware built with the Triada backdoor",
    t(
      ", como en el firmware fabricado con la puerta trasera Triada",
      ", as in firmware built with the Triada backdoor",
      ", comme dans les firmwares fabriqués avec la porte dérobée Triada",
      ", wie in Firmware, die mit der Hintertür Triada gebaut wurde",
      ", come nei firmware costruiti con la backdoor Triada",
      ", como no firmware fabricado com a porta traseira Triada",
    ),
  ],
  [
    "programs on the system partitions run with their owner's rights for anyone (setuid), which Android has not used since version 4.3: ",
    t(
      "programas de las particiones del sistema se ejecutan con los permisos de su dueño para cualquiera (setuid), algo que Android no usa desde la versión 4.3: ",
      "programs on the system partitions run with their owner’s rights for anyone (setuid), which Android has not used since version 4.3: ",
      "des programmes des partitions système s’exécutent avec les droits de leur propriétaire pour n’importe qui (setuid), ce qu’Android n’utilise plus depuis la version 4.3 : ",
      "Programme auf den Systempartitionen laufen für jeden mit den Rechten ihres Eigentümers (setuid), was Android seit Version 4.3 nicht mehr nutzt: ",
      "programmi delle partizioni di sistema vengono eseguiti con i permessi del proprietario per chiunque (setuid), cosa che Android non usa dalla versione 4.3: ",
      "programas das partições do sistema são executados com os direitos do seu dono para qualquer pessoa (setuid), algo que o Android não usa desde a versão 4.3: ",
    ),
  ],
  [
    "The temporary folder of USB debugging holds files written by root on a phone that is not rooted: ",
    t(
      "La carpeta temporal de la depuración USB tiene archivos escritos por root en un móvil que no está rooteado: ",
      "The temporary folder of USB debugging holds files written by root on a phone that is not rooted: ",
      "Le dossier temporaire du débogage USB contient des fichiers écrits par root sur un téléphone qui n’est pas rooté : ",
      "Der temporäre Ordner des USB-Debuggings enthält Dateien, die Root auf einem nicht gerooteten Gerät geschrieben hat: ",
      "La cartella temporanea del debug USB contiene file scritti da root su un telefono che non ha il root: ",
      "A pasta temporária da depuração USB tem ficheiros escritos por root num telemóvel que não tem root: ",
    ),
  ],
  [
    "root left files in the temporary folder of USB debugging: ",
    t(
      "root dejó archivos en la carpeta temporal de la depuración USB: ",
      "root left files in the temporary folder of USB debugging: ",
      "root a laissé des fichiers dans le dossier temporaire du débogage USB : ",
      "Root hat Dateien im temporären Ordner des USB-Debuggings hinterlassen: ",
      "root ha lasciato file nella cartella temporanea del debug USB: ",
      "root deixou ficheiros na pasta temporária da depuração USB: ",
    ),
  ],
  [
    "its restricted settings were allowed, which Android blocks for apps from outside the stores",
    t(
      "se permitieron sus ajustes restringidos, que Android bloquea a las apps de fuera de las tiendas",
      "its restricted settings were allowed, which Android blocks for apps from outside the stores",
      "ses paramètres restreints ont été autorisés, ce qu’Android bloque pour les applications hors des boutiques",
      "ihre eingeschränkten Einstellungen wurden erlaubt, die Android für Apps von außerhalb der Stores sperrt",
      "le sue impostazioni con restrizioni sono state consentite, che Android blocca per le app esterne agli store",
      "as suas definições restritas foram permitidas, algo que o Android bloqueia para apps de fora das lojas",
    ),
  ],
  [
    "Protection against harmful apps is turned off: ",
    t(
      "La protección contra apps dañinas está desactivada: ",
      "Protection against harmful apps is turned off: ",
      "La protection contre les applications malveillantes est désactivée : ",
      "Der Schutz vor schädlichen Apps ist ausgeschaltet: ",
      "La protezione contro le app dannose è disattivata: ",
      "A proteção contra apps prejudiciais está desativada: ",
    ),
  ],
  [
    "Google Play Protect does not check apps",
    t(
      "Google Play Protect no revisa las apps",
      "Google Play Protect does not check apps",
      "Google Play Protect ne vérifie pas les applications",
      "Google Play Protect prüft keine Apps",
      "Google Play Protect non controlla le app",
      "o Google Play Protect não verifica as apps",
    ),
  ],
  [
    "apps installed from a computer over USB are not checked",
    t(
      "no se revisan las apps instaladas desde un ordenador por USB",
      "apps installed from a computer over USB are not checked",
      "les applications installées depuis un ordinateur par USB ne sont pas vérifiées",
      "per USB von einem Computer installierte Apps werden nicht geprüft",
      "le app installate da un computer via USB non vengono controllate",
      "as apps instaladas a partir de um computador por USB não são verificadas",
    ),
  ],
  [
    "unknown apps are not sent to Google for checking",
    t(
      "las apps desconocidas no se envían a Google para revisarlas",
      "unknown apps are not sent to Google for checking",
      "les applications inconnues ne sont pas envoyées à Google pour vérification",
      "unbekannte Apps werden nicht zur Prüfung an Google gesendet",
      "le app sconosciute non vengono inviate a Google per il controllo",
      "as apps desconhecidas não são enviadas à Google para verificação",
    ),
  ],
  [
    "security apps are turned off: ",
    t(
      "hay apps de seguridad desactivadas: ",
      "security apps are turned off: ",
      "des applications de sécurité sont désactivées : ",
      "Sicherheits-Apps sind ausgeschaltet: ",
      "alcune app di sicurezza sono disattivate: ",
      "há apps de segurança desativadas: ",
    ),
  ],
  [
    "an attachment named as an image is a PDF document, the way FORCEDENTRY reached the image decoder",
    t(
      "un adjunto con nombre de imagen es un documento PDF, como FORCEDENTRY llegaba al decodificador de imágenes",
      "an attachment named as an image is a PDF document, the way FORCEDENTRY reached the image decoder",
      "une pièce jointe nommée comme une image est un document PDF, comme FORCEDENTRY atteignait le décodeur d’images",
      "ein Anhang mit Bildnamen ist ein PDF-Dokument, so erreichte FORCEDENTRY den Bilddecoder",
      "un allegato con nome di immagine è un documento PDF, come FORCEDENTRY raggiungeva il decoder delle immagini",
      "um anexo com nome de imagem é um documento PDF, como o FORCEDENTRY chegava ao descodificador de imagens",
    ),
  ],
  [
    "an attachment named as an image is a Photoshop document, the way FORCEDENTRY reached the image decoder",
    t(
      "un adjunto con nombre de imagen es un documento de Photoshop, como FORCEDENTRY llegaba al decodificador de imágenes",
      "an attachment named as an image is a Photoshop document, the way FORCEDENTRY reached the image decoder",
      "une pièce jointe nommée comme une image est un document Photoshop, comme FORCEDENTRY atteignait le décodeur d’images",
      "ein Anhang mit Bildnamen ist ein Photoshop-Dokument, so erreichte FORCEDENTRY den Bilddecoder",
      "un allegato con nome di immagine è un documento Photoshop, come FORCEDENTRY raggiungeva il decoder delle immagini",
      "um anexo com nome de imagem é um documento do Photoshop, como o FORCEDENTRY chegava ao descodificador de imagens",
    ),
  ],
  [
    "a Wallet pass holds a WebP image, the way BLASTPASS was delivered",
    t(
      "un pase de Wallet contiene una imagen WebP, como se entregaba BLASTPASS",
      "a Wallet pass holds a WebP image, the way BLASTPASS was delivered",
      "une carte Wallet contient une image WebP, comme BLASTPASS était livré",
      "ein Wallet-Pass enthält ein WebP-Bild, so wurde BLASTPASS zugestellt",
      "un pass di Wallet contiene un’immagine WebP, come veniva consegnato BLASTPASS",
      "um passe da Wallet contém uma imagem WebP, como o BLASTPASS era entregue",
    ),
  ],
  [
    "; received on ",
    t(
      "; recibido el ",
      "; received on ",
      " ; reçu le ",
      "; empfangen am ",
      "; ricevuto il ",
      "; recebido em ",
    ),
  ],
  [
    "its name imitates the iOS program ",
    t(
      "su nombre imita el del programa de iOS ",
      "its name imitates the iOS program ",
      "son nom imite celui du programme d’iOS ",
      "sein Name ahmt das iOS-Programm nach: ",
      "il suo nome imita quello del programma di iOS ",
      "o seu nome imita o do programa do iOS ",
    ),
  ],
  [
    "a debugger had taken control of it, which iOS allows only for apps in development",
    t(
      "un depurador había tomado su control, algo que iOS solo permite con apps en desarrollo",
      "a debugger had taken control of it, which iOS allows only for apps in development",
      "un débogueur en avait pris le contrôle, ce qu’iOS ne permet que pour les applications en développement",
      "ein Debugger hatte ihn übernommen, was iOS nur bei Apps in Entwicklung erlaubt",
      "un debugger ne aveva preso il controllo, cosa che iOS consente solo alle app in sviluppo",
      "um depurador tinha tomado o seu controlo, algo que o iOS só permite em apps em desenvolvimento",
    ),
  ],
  [
    "it was signed ad hoc, without a certificate, which iOS allows only for its own system",
    t(
      "estaba firmado ad hoc, sin certificado, algo que iOS solo permite a su propio sistema",
      "it was signed ad hoc, without a certificate, which iOS allows only for its own system",
      "il était signé ad hoc, sans certificat, ce qu’iOS ne permet qu’à son propre système",
      "er war ad hoc signiert, ohne Zertifikat, was iOS nur seinem eigenen System erlaubt",
      "era firmato ad hoc, senza certificato, cosa che iOS consente solo al proprio sistema",
      "estava assinado ad hoc, sem certificado, algo que o iOS só permite ao seu próprio sistema",
    ),
  ],
  [
    "its code no longer matched its signature, yet it kept running",
    t(
      "su código ya no coincidía con su firma y aun así siguió ejecutándose",
      "its code no longer matched its signature, yet it kept running",
      "son code ne correspondait plus à sa signature, et il a continué de tourner",
      "sein Code passte nicht mehr zu seiner Signatur, und er lief trotzdem weiter",
      "il suo codice non corrispondeva più alla firma, eppure ha continuato a funzionare",
      "o seu código já não correspondia à assinatura e mesmo assim continuou a correr",
    ),
  ],
  [
    "the kernel's code-signing enforcement was off for it",
    t(
      "la verificación de firmas de código del núcleo estaba desactivada para él",
      "the kernel’s code-signing enforcement was off for it",
      "le contrôle des signatures de code du noyau était désactivé pour lui",
      "die Codesignaturprüfung des Kernels war für ihn ausgeschaltet",
      "il controllo delle firme di codice del kernel era disattivato per lui",
      "a verificação de assinaturas de código do kernel estava desativada para ele",
    ),
  ],
  [
    ": one frame of an Apple process lay outside the programs and libraries it had loaded",
    t(
      ": un marco de un proceso de Apple quedaba fuera de los programas y bibliotecas que había cargado",
      ": one frame of an Apple process lay outside the programs and libraries it had loaded",
      " : une trame d’un processus d’Apple se trouvait hors des programmes et bibliothèques qu’il avait chargés",
      ": ein Frame eines Apple-Prozesses lag außerhalb der Programme und Bibliotheken, die er geladen hatte",
      ": un frame di un processo di Apple si trovava fuori dai programmi e dalle librerie che aveva caricato",
      ": um quadro de um processo da Apple ficava fora dos programas e bibliotecas que tinha carregado",
    ),
  ],
  [
    ": an Apple process was running code that is in none of the programs and libraries it had loaded",
    t(
      ": un proceso de Apple ejecutaba código que no está en ninguno de los programas y bibliotecas que había cargado",
      ": an Apple process was running code that is in none of the programs and libraries it had loaded",
      " : un processus d’Apple exécutait du code qui ne se trouve dans aucun des programmes et bibliothèques qu’il avait chargés",
      ": ein Apple-Prozess führte Code aus, der in keinem der Programme und Bibliotheken steht, die er geladen hatte",
      ": un processo di Apple eseguiva codice che non si trova in nessuno dei programmi e delle librerie che aveva caricato",
      ": um processo da Apple executava código que não está em nenhum dos programas e bibliotecas que tinha carregado",
    ),
  ],
  [
    ": an app signed for development was running; such apps are installed from a computer, not from the App Store",
    t(
      ": se estaba ejecutando una app firmada para desarrollo; estas apps se instalan desde un ordenador, no desde la App Store",
      ": an app signed for development was running; such apps are installed from a computer, not from the App Store",
      " : une application signée pour le développement était en cours d’exécution ; ces applications s’installent depuis un ordinateur, pas depuis l’App Store",
      ": eine für die Entwicklung signierte App lief; solche Apps werden von einem Computer installiert, nicht aus dem App Store",
      ": era in esecuzione un’app firmata per lo sviluppo; queste app si installano da un computer, non dall’App Store",
      ": estava em execução uma app assinada para desenvolvimento; estas apps são instaladas a partir de um computador, não da App Store",
    ),
  ],
  [
    ": an app that is not Apple's ran with the signature of Apple's own system",
    t(
      ": una app que no es de Apple se ejecutó con la firma del propio sistema de Apple",
      ": an app that is not Apple’s ran with the signature of Apple’s own system",
      " : une application qui n’est pas d’Apple a tourné avec la signature du système d’Apple",
      ": eine App, die nicht von Apple ist, lief mit der Signatur von Apples eigenem System",
      ": un’app che non è di Apple è stata eseguita con la firma del sistema di Apple",
      ": uma app que não é da Apple foi executada com a assinatura do próprio sistema da Apple",
    ),
  ],
  [
    ": a program copied to the phone was running with the access of USB debugging, from ",
    t(
      ": un programa copiado al móvil se estaba ejecutando con el acceso de la depuración USB, desde ",
      ": a program copied to the phone was running with the access of USB debugging, from ",
      " : un programme copié sur le téléphone tournait avec l’accès du débogage USB, depuis ",
      ": ein auf das Gerät kopiertes Programm lief mit den Rechten des USB-Debuggings, aus ",
      ": un programma copiato sul telefono era in esecuzione con l’accesso del debug USB, ",
      ": um programa copiado para o telemóvel estava em execução com o acesso da depuração USB, a partir ",
    ),
  ],
  [
    "the system volume was mounted writable, which only a jailbreak does",
    t(
      "el volumen del sistema estaba montado con escritura, algo que solo hace un jailbreak",
      "the system volume was mounted writable, which only a jailbreak does",
      "le volume système était monté en écriture, ce que seul un jailbreak fait",
      "das Systemvolume war beschreibbar eingebunden, was nur ein Jailbreak tut",
      "il volume di sistema era montato in scrittura, cosa che fa solo un jailbreak",
      "o volume do sistema estava montado com escrita, algo que só um jailbreak faz",
    ),
  ],
  [
    "the system volume was not sealed, which only a jailbreak does",
    t(
      "el volumen del sistema no estaba sellado, algo que solo hace un jailbreak",
      "the system volume was not sealed, which only a jailbreak does",
      "le volume système n’était pas scellé, ce que seul un jailbreak fait",
      "das Systemvolume war nicht versiegelt, was nur ein Jailbreak tut",
      "il volume di sistema non era sigillato, cosa che fa solo un jailbreak",
      "o volume do sistema não estava selado, algo que só um jailbreak faz",
    ),
  ],
  [
    "; App Store apps cannot start other programs",
    t(
      "; las apps de la App Store no pueden iniciar otros programas",
      "; App Store apps cannot start other programs",
      " ; les applications de l’App Store ne peuvent pas lancer d’autres programmes",
      "; App-Store-Apps können keine anderen Programme starten",
      "; le app dell’App Store non possono avviare altri programmi",
      "; as apps da App Store não podem iniciar outros programas",
    ),
  ],
  [
    ", where iOS and App Store apps never keep code",
    t(
      ", donde iOS y las apps de la App Store nunca guardan código",
      ", where iOS and App Store apps never keep code",
      ", où iOS et les apps de l’App Store ne gardent jamais de code",
      ", wo iOS und App-Store-Apps nie Code ablegen",
      ", dove iOS e le app dell’App Store non tengono mai codice",
      ", onde o iOS e as apps da App Store nunca guardam código",
    ),
  ],
  [
    "a superuser (root) service was running: ",
    t(
      "se estaba ejecutando un servicio de superusuario (root): ",
      "a superuser (root) service was running: ",
      "un service superutilisateur (root) tournait : ",
      "ein Superuser-Dienst (Root) lief: ",
      "era in esecuzione un servizio di superutente (root): ",
      "estava em execução um serviço de superutilizador (root): ",
    ),
  ],
  [
    "an app's private folder",
    t(
      "la carpeta privada de una app",
      "an app’s private folder",
      "le dossier privé d’une application",
      "dem privaten Ordner einer App",
      "dalla cartella privata di un’app",
      "da pasta privada de uma app",
    ),
  ],
  [
    "the temporary folder of USB debugging",
    t(
      "la carpeta temporal de la depuración USB",
      "the temporary folder of USB debugging",
      "le dossier temporaire du débogage USB",
      "dem temporären Ordner des USB-Debuggings",
      "dalla cartella temporanea del debug USB",
      "da pasta temporária da depuração USB",
    ),
  ],
  [
    "shared storage, which apps can write",
    t(
      "el almacenamiento compartido, donde pueden escribir las apps",
      "shared storage, which apps can write",
      "le stockage partagé, où les applications peuvent écrire",
      "dem gemeinsamen Speicher, in den Apps schreiben können",
      "dall’archivio condiviso, dove le app possono scrivere",
      "do armazenamento partilhado, onde as apps podem escrever",
    ),
  ],
  [
    "a library was loaded from ",
    t(
      "se cargó una biblioteca desde ",
      "a library was loaded from ",
      "une bibliothèque a été chargée depuis ",
      "eine Bibliothek wurde geladen aus ",
      "è stata caricata una libreria da ",
      "foi carregada uma biblioteca a partir de ",
    ),
  ],
  [
    ": started by the app ",
    t(
      ": iniciado por la app ",
      ": started by the app ",
      " : lancé par l’application ",
      ": gestartet von der App ",
      ": avviato dall’app ",
      ": iniciado pela app ",
    ),
  ],
  [
    "; loaded by ",
    t(
      "; cargada por ",
      "; loaded by ",
      " ; chargée par ",
      "; geladen von ",
      "; caricata da ",
      "; carregada por ",
    ),
  ],
  [
    "signing certificate of ",
    t(
      "certificado de firma de ",
      "signing certificate of ",
      "certificat de signature de ",
      "Signaturzertifikat von ",
      "certificato di firma di ",
      "certificado de assinatura de ",
    ),
  ],
  [
    "the iPhone is jailbroken: programs ran from a jailbreak's folders",
    t(
      "el iPhone tiene jailbreak: se ejecutaron programas desde las carpetas de un jailbreak",
      "the iPhone is jailbroken: programs ran from a jailbreak's folders",
      "l’iPhone est jailbreaké : des programmes ont tourné depuis les dossiers d’un jailbreak",
      "das iPhone ist gejailbreakt: Programme liefen aus den Ordnern eines Jailbreaks",
      "l’iPhone ha il jailbreak: alcuni programmi sono stati eseguiti dalle cartelle di un jailbreak",
      "o iPhone tem jailbreak: foram executados programas a partir das pastas de um jailbreak",
    ),
  ],
  [
    "installed from a computer over USB (ADB), not from an app store",
    t(
      "instalada desde un ordenador por USB (ADB), no desde una tienda",
      "installed from a computer over USB (ADB), not from an app store",
      "installée depuis un ordinateur par USB (ADB), pas depuis une boutique",
      "per USB von einem Computer installiert (ADB), nicht aus einem Store",
      "installata da un computer tramite USB (ADB), non da uno store",
      "instalada a partir de um computador por USB (ADB), não de uma loja",
    ),
  ],
  [
    "used location while not on screen",
    t(
      "usó la ubicación sin estar en pantalla",
      "used location while not on screen",
      "a utilisé la localisation hors écran",
      "nutzte den Standort im Hintergrund",
      "ha usato la posizione fuori dallo schermo",
      "usou a localização sem estar no ecrã",
    ),
  ],
  [
    "link to a dynamic DNS name, which follows a home or rented connection",
    t(
      "enlace a un nombre de DNS dinámico, que sigue a una conexión doméstica o alquilada",
      "link to a dynamic DNS name, which follows a home or rented connection",
      "lien vers un nom DNS dynamique, qui suit une connexion domestique ou louée",
      "Link zu einem dynamischen DNS-Namen, der einem privaten oder gemieteten Anschluss folgt",
      "link a un nome DNS dinamico, che segue una connessione domestica o noleggiata",
      "ligação para um nome de DNS dinâmico, que acompanha um acesso à internet doméstico ou alugado",
    ),
  ],
  [
    "link to a tunnel that exposes a computer to the internet",
    t(
      "enlace a un túnel que expone un ordenador a internet",
      "link to a tunnel that exposes a computer to the internet",
      "lien vers un tunnel qui expose un ordinateur à Internet",
      "Link zu einem Tunnel, der einen Computer im Internet erreichbar macht",
      "link a un tunnel che espone un computer a internet",
      "ligação para um túnel que expõe um computador à internet",
    ),
  ],
  [
    "link to a service that keeps what is sent to it for someone to collect",
    t(
      "enlace a un servicio que guarda lo que recibe para que alguien lo recoja",
      "link to a service that keeps what is sent to it for someone to collect",
      "lien vers un service qui conserve ce qu’on lui envoie pour que quelqu’un le récupère",
      "Link zu einem Dienst, der alles Gesendete aufbewahrt, bis jemand es abholt",
      "link a un servizio che conserva ciò che riceve perché qualcuno lo recuperi",
      "ligação para um serviço que guarda o que recebe para alguém o recolher",
    ),
  ],
  [
    "link to a bare IP address instead of a domain name",
    t(
      "enlace a una dirección IP en lugar de un nombre de dominio",
      "link to a bare IP address instead of a domain name",
      "lien vers une adresse IP au lieu d’un nom de domaine",
      "Link zu einer reinen IP-Adresse statt eines Domainnamens",
      "link a un indirizzo IP invece che a un nome di dominio",
      "ligação para um endereço IP em vez de um nome de domínio",
    ),
  ],
  [
    "a dynamic DNS name, which follows a home or rented connection",
    t(
      "un nombre de DNS dinámico, que sigue a una conexión doméstica o alquilada",
      "a dynamic DNS name, which follows a home or rented connection",
      "un nom DNS dynamique, qui suit une connexion domestique ou louée",
      "ein dynamischer DNS-Name, der einem privaten oder gemieteten Anschluss folgt",
      "un nome DNS dinamico, che segue una connessione domestica o noleggiata",
      "um nome de DNS dinâmico, que acompanha um acesso à internet doméstico ou alugado",
    ),
  ],
  [
    "a tunnel that exposes a computer to the internet",
    t(
      "un túnel que expone un ordenador a internet",
      "a tunnel that exposes a computer to the internet",
      "un tunnel qui expose un ordinateur à Internet",
      "ein Tunnel, der einen Computer im Internet erreichbar macht",
      "un tunnel che espone un computer a internet",
      "um túnel que expõe um computador à internet",
    ),
  ],
  [
    "a service that keeps what is sent to it for someone to collect",
    t(
      "un servicio que guarda lo que recibe para que alguien lo recoja",
      "a service that keeps what is sent to it for someone to collect",
      "un service qui conserve ce qu’on lui envoie pour que quelqu’un le récupère",
      "ein Dienst, der alles Gesendete aufbewahrt, bis jemand es abholt",
      "un servizio che conserva ciò che riceve perché qualcuno lo recuperi",
      "um serviço que guarda o que recebe para alguém o recolher",
    ),
  ],
  [
    "contacted by the phone",
    t(
      "contactado por el móvil",
      "contacted by the phone",
      "contacté par le téléphone",
      "vom Telefon kontaktiert",
      "contattato dal telefono",
      "contactado pelo telemóvel",
    ),
  ],
  [
    "attributed network packet:",
    t(
      "paquete de red del móvil:",
      "attributed network packet:",
      "paquet réseau du téléphone :",
      "Netzwerkpaket des Telefons:",
      "pacchetto di rete del telefono:",
      "pacote de rede do telemóvel:",
    ),
  ],
  [
    "attributed DNS question:",
    t(
      "consulta DNS del móvil:",
      "attributed DNS question:",
      "requête DNS du téléphone :",
      "DNS-Anfrage des Telefons:",
      "richiesta DNS del telefono:",
      "consulta DNS do telemóvel:",
    ),
  ],
  [
    "attributed DNS alias:",
    t(
      "alias DNS del móvil:",
      "attributed DNS alias:",
      "alias DNS du téléphone :",
      "DNS-Alias des Telefons:",
      "alias DNS del telefono:",
      "alias DNS do telemóvel:",
    ),
  ],
  [
    "attributed TLS server name:",
    t(
      "nombre de servidor TLS del móvil:",
      "attributed TLS server name:",
      "nom de serveur TLS du téléphone :",
      "TLS-Servername des Telefons:",
      "nome del server TLS del telefono:",
      "nome de servidor TLS do telemóvel:",
    ),
  ],
  [
    "attributed HTTP host:",
    t(
      "host HTTP del móvil:",
      "attributed HTTP host:",
      "hôte HTTP du téléphone :",
      "HTTP-Host des Telefons:",
      "host HTTP del telefono:",
      "host HTTP do telemóvel:",
    ),
  ],
  [
    "an executable ran from a folder this analysis does not recognise",
    t(
      "se ejecutó un programa desde una carpeta que este análisis no reconoce",
      "an executable ran from a folder this analysis does not recognise",
      "un exécutable a tourné depuis un dossier que cette analyse ne reconnaît pas",
      "ein Programm lief aus einem Ordner, den diese Analyse nicht kennt",
      "un eseguibile è stato avviato da una cartella che questa analisi non riconosce",
      "um executável correu a partir de uma pasta que esta análise não reconhece",
    ),
  ],
  [
    "an executable ran from ",
    t(
      "se ejecutó un programa desde ",
      "an executable ran from ",
      "un exécutable a tourné depuis ",
      "ein Programm lief aus ",
      "un eseguibile è stato avviato da ",
      "um executável correu a partir de ",
    ),
  ],
  [
    ", where iOS and App Store apps never run code",
    t(
      ", donde iOS y las apps de la App Store nunca ejecutan código",
      ", where iOS and App Store apps never run code",
      ", où iOS et les apps de l’App Store n’exécutent jamais de code",
      ", wo iOS und App-Store-Apps nie Code ausführen",
      ", dove iOS e le app dell’App Store non eseguono mai codice",
      ", onde o iOS e as apps da App Store nunca executam código",
    ),
  ],
  [
    "a system database folder",
    t(
      "una carpeta de bases de datos del sistema",
      "a system database folder",
      "un dossier de bases de données du système",
      "einem Datenbankordner des Systems",
      "una cartella di database di sistema",
      "uma pasta de bases de dados do sistema",
    ),
  ],
  [
    "a temporary folder",
    t(
      "una carpeta temporal",
      "a temporary folder",
      "un dossier temporaire",
      "einem temporären Ordner",
      "una cartella temporanea",
      "uma pasta temporária",
    ),
  ],
  [
    "the system administrator's folder",
    t(
      "la carpeta del administrador del sistema",
      "the system administrator's folder",
      "le dossier de l’administrateur du système",
      "dem Ordner des Systemadministrators",
      "la cartella dell’amministratore di sistema",
      "a pasta do administrador do sistema",
    ),
  ],
  [
    "the user's data folder",
    t(
      "la carpeta de datos del usuario",
      "the user's data folder",
      "le dossier de données de l’utilisateur",
      "dem Datenordner des Nutzers",
      "la cartella dei dati dell’utente",
      "a pasta de dados do utilizador",
    ),
  ],
  [
    "an app's data folder",
    t(
      "la carpeta de datos de una app",
      "an app's data folder",
      "le dossier de données d’une app",
      "dem Datenordner einer App",
      "la cartella dei dati di un’app",
      "a pasta de dados de uma app",
    ),
  ],
  [
    "a shared data folder",
    t(
      "una carpeta de datos compartidos",
      "a shared data folder",
      "un dossier de données partagées",
      "einem Ordner für gemeinsame Daten",
      "una cartella di dati condivisi",
      "uma pasta de dados partilhados",
    ),
  ],
  [
    "a disguised path",
    t(
      "una ruta disfrazada",
      "a disguised path",
      "un chemin déguisé",
      "einem getarnten Pfad",
      "un percorso camuffato",
      "um caminho disfarçado",
    ),
  ],
  [
    "was running when the sysdiagnose was created",
    t(
      "estaba en ejecución al crearse el sysdiagnose",
      "was running when the sysdiagnose was created",
      "était en cours d’exécution à la création du sysdiagnose",
      "lief, als die Sysdiagnose erstellt wurde",
      "era in esecuzione quando è stato creato il sysdiagnose",
      "estava em execução quando o sysdiagnose foi criado",
    ),
  ],
  [
    "its name imitates an Apple system service",
    t(
      "su nombre imita un servicio del sistema de Apple",
      "its name imitates an Apple system service",
      "son nom imite un service système d’Apple",
      "sein Name ahmt einen Apple-Systemdienst nach",
      "il suo nome imita un servizio di sistema Apple",
      "o seu nome imita um serviço do sistema da Apple",
    ),
  ],
  [
    "SMS or iMessage",
    t(
      "SMS o iMessage",
      "SMS or iMessage",
      "SMS ou iMessage",
      "SMS oder iMessage",
      "SMS o iMessage",
      "SMS ou iMessage",
    ),
  ],
  [
    "Safari history",
    t(
      "historial de Safari",
      "Safari history",
      "historique de Safari",
      "Safari-Verlauf",
      "cronologia di Safari",
      "histórico do Safari",
    ),
  ],
  [
    "Chrome history",
    t(
      "historial de Chrome",
      "Chrome history",
      "historique de Chrome",
      "Chrome-Verlauf",
      "cronologia di Chrome",
      "histórico do Chrome",
    ),
  ],
  [
    "Firefox history",
    t(
      "historial de Firefox",
      "Firefox history",
      "historique de Firefox",
      "Firefox-Verlauf",
      "cronologia di Firefox",
      "histórico do Firefox",
    ),
  ],
  [
    "disabled Google Play Services apps verification",
    t(
      "verificación de apps de Google Play Services desactivada",
      "disabled Google Play Services apps verification",
      "vérification des applications par Google Play Services désactivée",
      "App-Überprüfung der Google-Play-Dienste deaktiviert",
      "verifica delle app di Google Play Services disattivata",
      "verificação de apps dos Serviços do Google Play desativada",
    ),
  ],
  [
    "disabled Google Play Protect",
    t(
      "Google Play Protect desactivado",
      "disabled Google Play Protect",
      "Google Play Protect désactivé",
      "Google Play Protect deaktiviert",
      "Google Play Protect disattivato",
      "Google Play Protect desativado",
    ),
  ],
  [
    "disabled APK package verification",
    t(
      "verificación de paquetes APK desactivada",
      "disabled APK package verification",
      "vérification des paquets APK désactivée",
      "APK-Paketprüfung deaktiviert",
      "verifica dei pacchetti APK disattivata",
      "verificação de pacotes APK desativada",
    ),
  ],
  [
    "disabled confirmation of adb apps installation",
    t(
      "confirmación de instalación de apps por ADB desactivada",
      "disabled confirmation of adb apps installation",
      "confirmation d’installation d’applications par ADB désactivée",
      "Bestätigung für App-Installationen über ADB deaktiviert",
      "conferma dell’installazione di app via ADB disattivata",
      "confirmação de instalação de apps por ADB desativada",
    ),
  ],
  [
    "disabled sharing of security reports",
    t(
      "envío de informes de seguridad desactivado",
      "disabled sharing of security reports",
      "partage des rapports de sécurité désactivé",
      "Teilen von Sicherheitsberichten deaktiviert",
      "condivisione dei rapporti di sicurezza disattivata",
      "partilha de relatórios de segurança desativada",
    ),
  ],
  [
    "disabled sharing of crash logs with manufacturer",
    t(
      "envío de registros de fallos al fabricante desactivado",
      "disabled sharing of crash logs with manufacturer",
      "partage des journaux de plantage avec le fabricant désactivé",
      "Teilen von Absturzprotokollen mit dem Hersteller deaktiviert",
      "condivisione dei log di arresto con il produttore disattivata",
      "partilha de registos de falhas com o fabricante desativada",
    ),
  ],
  [
    "disabled applications errors reports",
    t(
      "informes de errores de apps desactivados",
      "disabled applications errors reports",
      "rapports d’erreurs des applications désactivés",
      "Fehlerberichte von Apps deaktiviert",
      "segnalazioni di errori delle app disattivate",
      "relatórios de erros de apps desativados",
    ),
  ],
  [
    "enabled accessibility services",
    t(
      "servicios de accesibilidad activados",
      "enabled accessibility services",
      "services d’accessibilité activés",
      "Bedienungshilfen-Dienste aktiviert",
      "servizi di accessibilità attivati",
      "serviços de acessibilidade ativados",
    ),
  ],
  [
    "the bootloader is unlocked: the system can be modified with physical access",
    t(
      "el gestor de arranque está desbloqueado: el sistema se puede modificar con acceso físico",
      "the bootloader is unlocked: the system can be modified with physical access",
      "le chargeur d’amorçage est déverrouillé : le système peut être modifié avec un accès physique",
      "der Bootloader ist entsperrt: Das System lässt sich mit physischem Zugriff verändern",
      "il bootloader è sbloccato: il sistema può essere modificato con accesso fisico",
      "o bootloader está desbloqueado: o sistema pode ser modificado com acesso físico",
    ),
  ],
  [
    "the system is signed with test keys (custom or modified firmware)",
    t(
      "el sistema está firmado con claves de prueba (firmware personalizado o modificado)",
      "the system is signed with test keys (custom or modified firmware)",
      "le système est signé avec des clés de test (firmware personnalisé ou modifié)",
      "das System ist mit Testschlüsseln signiert (eigene oder veränderte Firmware)",
      "il sistema è firmato con chiavi di test (firmware personalizzato o modificato)",
      "o sistema está assinado com chaves de teste (firmware personalizado ou modificado)",
    ),
  ],
  [
    "SELinux is permissive: the system's app isolation is disabled",
    t(
      "SELinux está en modo permisivo: el aislamiento entre apps está desactivado",
      "SELinux is permissive: app isolation is turned off",
      "SELinux est permissif : l’isolement des applications est désactivé",
      "SELinux ist permissiv: Die App-Isolation ist deaktiviert",
      "SELinux è permissivo: l’isolamento delle app è disattivato",
      "o SELinux está permissivo: o isolamento entre apps está desativado",
    ),
  ],
  [
    "accessibility service enabled (can read the screen and typing)",
    t(
      "servicio de accesibilidad activado (puede leer la pantalla y lo que escribes)",
      "accessibility service on (can read the screen and typing)",
      "service d’accessibilité activé (peut lire l’écran et la saisie)",
      "Bedienungshilfe aktiv (kann Bildschirm und Eingaben lesen)",
      "servizio di accessibilità attivo (può leggere lo schermo e ciò che scrivi)",
      "serviço de acessibilidade ativo (pode ler o ecrã e o que escreves)",
    ),
  ],
  [
    "installed from an APK file, not from an app store",
    t(
      "instalada desde un archivo APK, no desde una tienda",
      "installed from an APK file, not from an app store",
      "installée depuis un fichier APK, pas depuis une boutique",
      "aus einer APK-Datei installiert, nicht aus einem Store",
      "installata da un file APK, non da uno store",
      "instalada a partir de um ficheiro APK, não de uma loja",
    ),
  ],
  [
    "its name imitates an Android or manufacturer component",
    t(
      "su nombre imita un componente de Android o del fabricante",
      "its name imitates an Android or manufacturer component",
      "son nom imite un composant d’Android ou du fabricant",
      "der Name ahmt eine Android- oder Herstellerkomponente nach",
      "il nome imita un componente di Android o del produttore",
      "o nome imita um componente do Android ou do fabricante",
    ),
  ],
  [
    "notification access (can read messages and codes)",
    t(
      "acceso a notificaciones (puede leer mensajes y códigos)",
      "notification access (can read messages and codes)",
      "accès aux notifications (peut lire messages et codes)",
      "Zugriff auf Mitteilungen (kann Nachrichten und Codes lesen)",
      "accesso alle notifiche (può leggere messaggi e codici)",
      "acesso a notificações (pode ler mensagens e códigos)",
    ),
  ],
  [
    "USB debugging accepts computers without asking",
    t(
      "la depuración USB acepta ordenadores sin preguntar",
      "USB debugging accepts computers without asking",
      "le débogage USB accepte les ordinateurs sans demander",
      "USB-Debugging akzeptiert Computer ohne Nachfrage",
      "il debug USB accetta computer senza chiedere",
      "a depuração USB aceita computadores sem perguntar",
    ),
  ],
  [
    "device administrator (can block its removal)",
    t(
      "administrador del dispositivo (puede impedir que se desinstale)",
      "device administrator (can block its removal)",
      "administrateur de l’appareil (peut empêcher sa suppression)",
      "Geräteadministrator (kann die Deinstallation verhindern)",
      "amministratore del dispositivo (può impedirne la rimozione)",
      "administrador do dispositivo (pode impedir a remoção)",
    ),
  ],
  [
    "always-on VPN (receives all traffic)",
    t(
      "VPN siempre activa (recibe todo el tráfico)",
      "always-on VPN (receives all traffic)",
      "VPN toujours active (reçoit tout le trafic)",
      "dauerhaftes VPN (empfängt den gesamten Verkehr)",
      "VPN sempre attiva (riceve tutto il traffico)",
      "VPN sempre ativa (recebe todo o tráfego)",
    ),
  ],
  [
    "superuser (root) binaries present",
    t(
      "hay binarios de superusuario (root)",
      "superuser (root) binaries present",
      "binaires superutilisateur (root) présents",
      "Superuser-Binärdateien (Root) vorhanden",
      "binari di superutente (root) presenti",
      "binários de superutilizador (root) presentes",
    ),
  ],
  [
    "keyboard enabled (can record typing)",
    t(
      "teclado activado (puede registrar lo que escribes)",
      "keyboard enabled (can record typing)",
      "clavier activé (peut enregistrer la saisie)",
      "Tastatur aktiv (kann Eingaben aufzeichnen)",
      "tastiera attiva (può registrare ciò che scrivi)",
      "teclado ativo (pode registar o que escreves)",
    ),
  ],
  [
    "its name uses system-like words",
    t(
      "su nombre usa palabras de sistema",
      "its name uses system-like words",
      "son nom utilise des mots système",
      "der Name nutzt systemähnliche Wörter",
      "il nome usa parole di sistema",
      "o nome usa palavras de sistema",
    ),
  ],
  [
    "its name refers to monitoring",
    t(
      "su nombre alude a vigilancia",
      "its name refers to monitoring",
      "son nom évoque la surveillance",
      "der Name verweist auf Überwachung",
      "il nome richiama la sorveglianza",
      "o nome refere vigilância",
    ),
  ],
  [
    "the system is a debuggable build",
    t(
      "el sistema es una compilación depurable",
      "the system is a debuggable build",
      "le système est une version débogable",
      "das System ist ein Debug-Build",
      "il sistema è una build di debug",
      "o sistema é uma compilação depurável",
    ),
  ],
  [
    "runs in the background but has never been on screen in the phone's usage records",
    t(
      "funciona en segundo plano pero nunca ha estado en pantalla según el registro de uso del móvil",
      "runs in the background but has never been on screen in the phone's usage records",
      "fonctionne en arrière-plan mais n’a jamais été à l’écran selon les statistiques d’utilisation du téléphone",
      "läuft im Hintergrund, war laut Nutzungsstatistik des Telefons aber nie auf dem Bildschirm",
      "funziona in background ma secondo le statistiche d’uso del telefono non è mai stata sullo schermo",
      "funciona em segundo plano mas nunca esteve no ecrã segundo as estatísticas de utilização do telefone",
    ),
  ],
  [
    "no icon in the app launcher",
    t(
      "sin icono en el menú de apps",
      "no icon in the app launcher",
      "aucune icône dans le lanceur",
      "kein Symbol im App-Menü",
      "nessuna icona nel launcher",
      "sem ícone no menu de apps",
    ),
  ],
  [
    "permissions granted",
    t(
      "permisos concedidos",
      "permissions granted",
      "autorisations accordées",
      "erteilte Berechtigungen",
      "permessi concessi",
      "permissões concedidas",
    ),
  ],
  [
    "used the microphone while not on screen",
    t(
      "usó el micrófono sin estar en pantalla",
      "used the microphone while not on screen",
      "a utilisé le micro hors écran",
      "nutzte das Mikrofon im Hintergrund",
      "ha usato il microfono fuori dallo schermo",
      "usou o microfone sem estar no ecrã",
    ),
  ],
  [
    "recorded the screen while not on screen",
    t(
      "grabó la pantalla sin estar en primer plano",
      "recorded the screen while not on screen",
      "a enregistré l’écran hors écran",
      "zeichnete im Hintergrund den Bildschirm auf",
      "ha registrato lo schermo fuori dallo schermo",
      "gravou o ecrã sem estar no ecrã",
    ),
  ],
  [
    "used the camera while not on screen",
    t(
      "usó la cámara sin estar en pantalla",
      "used the camera while not on screen",
      "a utilisé la caméra hors écran",
      "nutzte die Kamera im Hintergrund",
      "ha usato la fotocamera fuori dallo schermo",
      "usou a câmara sem estar no ecrã",
    ),
  ],
  [
    "System integrity",
    t(
      "Integridad del sistema",
      "System integrity",
      "Intégrité du système",
      "Systemintegrität",
      "Integrità del sistema",
      "Integridade do sistema",
    ),
  ],
  [
    "default phone app (handles every call)",
    t(
      "app de teléfono predeterminada (gestiona todas las llamadas)",
      "default phone app (handles every call)",
      "application Téléphone par défaut (gère tous les appels)",
      "Standard-Telefon-App (verwaltet alle Anrufe)",
      "app Telefono predefinita (gestisce tutte le chiamate)",
      "app de telefone predefinida (gere todas as chamadas)",
    ),
  ],
  [
    "call screening (sees every incoming call)",
    t(
      "filtro de llamadas (ve cada llamada entrante)",
      "call screening (sees every incoming call)",
      "filtrage des appels (voit chaque appel entrant)",
      "Anrufprüfung (sieht jeden eingehenden Anruf)",
      "filtro chiamate (vede ogni chiamata in arrivo)",
      "filtragem de chamadas (vê cada chamada recebida)",
    ),
  ],
  [
    "default SMS app",
    t(
      "app de SMS predeterminada",
      "default SMS app",
      "application SMS par défaut",
      "Standard-SMS-App",
      "app SMS predefinita",
      "app de SMS predefinida",
    ),
  ],
  [
    "first installed",
    t(
      "instalada por primera vez el",
      "first installed",
      "installée pour la première fois le",
      "erstmals installiert am",
      "installata per la prima volta il",
      "instalada pela primeira vez em",
    ),
  ],
  [
    "(phone time)",
    t(
      "(hora del móvil)",
      "(phone time)",
      "(heure du téléphone)",
      "(Gerätezeit)",
      "(ora del telefono)",
      "(hora do telemóvel)",
    ),
  ],
  [
    "pre-installed",
    t(
      "preinstalada",
      "pre-installed",
      "préinstallée",
      "vorinstalliert",
      "preinstallata",
      "pré-instalada",
    ),
  ],
  [
    "installed by",
    t(
      "instalada por",
      "installed by",
      "installée par",
      "installiert von",
      "installata da",
      "instalada por",
    ),
  ],
  [
    "installed from",
    t(
      "instalada desde",
      "installed from",
      "installée depuis",
      "installiert aus",
      "installata da",
      "instalada a partir de",
    ),
  ],
  [
    " (subdomain of ",
    t(
      " (subdominio de ",
      " (subdomain of ",
      " (sous-domaine de ",
      " (Subdomain von ",
      " (sottodominio di ",
      " (subdomínio de ",
    ),
  ],
  [
    "background location",
    t(
      "ubicación en segundo plano",
      "background location",
      "localisation en arrière-plan",
      "Standort im Hintergrund",
      "posizione in background",
      "localização em segundo plano",
    ),
  ],
  [
    "precise location",
    t(
      "ubicación precisa",
      "precise location",
      "localisation précise",
      "genauer Standort",
      "posizione precisa",
      "localização precisa",
    ),
  ],
  [
    "drawing over other apps",
    t(
      "mostrarse sobre otras apps",
      "drawing over other apps",
      "affichage par-dessus d’autres applications",
      "Einblenden über anderen Apps",
      "visualizzazione sopra altre app",
      "sobreposição a outras apps",
    ),
  ],
  [
    "call log",
    t(
      "registro de llamadas",
      "call log",
      "journal d’appels",
      "Anrufliste",
      "registro chiamate",
      "registo de chamadas",
    ),
  ],
  [
    "microphone",
    t("micrófono", "microphone", "micro", "Mikrofon", "microfono", "microfone"),
  ],
  [
    ", camera",
    t(
      ", cámara",
      ", camera",
      ", caméra",
      ", Kamera",
      ", fotocamera",
      ", câmara",
    ),
  ],
  [
    ": camera",
    t(
      ": cámara",
      ": camera",
      " : caméra",
      ": Kamera",
      ": fotocamera",
      ": câmara",
    ),
  ],
  [
    "contacts",
    t("contactos", "contacts", "contacts", "Kontakte", "contatti", "contactos"),
  ],
];

const LANGS: Language[] = ["es", "en", "fr", "de", "it", "pt"];
/** Enigm's phrases that carry data ($1, $2…): reasons, counts and dates. */
/** Enigm's phrases that carry data ($1, $2…): reasons, counts and dates.
 *  Applied before FRAGMENTS, which then translate the phrases around them. */
export const PATTERNS: Array<[RegExp, T]> = [
  [
    /^Suspicious app not installed from the App Store or MDM: /,
    t(
      "App sospechosa no instalada desde la App Store ni por gestión de dispositivos: ",
      "Suspicious app not installed from the App Store or MDM: ",
      "App suspecte non installée depuis l’App Store ni par une gestion des appareils : ",
      "Verdächtige App, nicht aus dem App Store oder per Geräteverwaltung installiert: ",
      "App sospetta non installata dall’App Store né tramite gestione dei dispositivi: ",
      "App suspeita não instalada a partir da App Store nem por gestão de dispositivos: ",
    ),
  ],
  [
    /^Suspicious application identified without softwareVersionBundleId/,
    t(
      "App sospechosa identificada sin identificador de paquete",
      "Suspicious app identified without a bundle identifier",
      "App suspecte identifiée sans identifiant de paquet",
      "Verdächtige App ohne Paketkennung erkannt",
      "App sospetta identificata senza identificatore del pacchetto",
      "App suspeita identificada sem identificador de pacote",
    ),
  ],
  [
    /^Malicious application (\S+) identified/,
    t(
      "App maliciosa $1 identificada",
      "Malicious app $1 identified",
      "Application malveillante $1 identifiée",
      "Schädliche App $1 erkannt",
      "App dannosa $1 identificata",
      "App maliciosa $1 identificada",
    ),
  ],
  [
    /^Found accessibility service: ("[^"]+") \(enabled and bound\)/,
    t(
      "Servicio de accesibilidad encontrado: $1 (activado y en uso)",
      "Accessibility service found: $1 (enabled and in use)",
      "Service d’accessibilité trouvé : $1 (activé et utilisé)",
      "Bedienungshilfe-Dienst gefunden: $1 (aktiviert und in Benutzung)",
      "Servizio di accessibilità trovato: $1 (attivato e in uso)",
      "Serviço de acessibilidade encontrado: $1 (ativado e em uso)",
    ),
  ],
  [
    /^Found accessibility service: ("[^"]+") \(enabled\)/,
    t(
      "Servicio de accesibilidad encontrado: $1 (activado)",
      "Accessibility service found: $1 (enabled)",
      "Service d’accessibilité trouvé : $1 (activé)",
      "Bedienungshilfe-Dienst gefunden: $1 (aktiviert)",
      "Servizio di accessibilità trovato: $1 (attivato)",
      "Serviço de acessibilidade encontrado: $1 (ativado)",
    ),
  ],
  [
    /^Found accessibility service: ("[^"]+") \(installed, enabled state not stated\)/,
    t(
      "Servicio de accesibilidad encontrado: $1 (instalado, sin indicar si está activado)",
      "Accessibility service found: $1 (installed, enabled state not stated)",
      "Service d’accessibilité trouvé : $1 (installé, sans indiquer s’il est activé)",
      "Bedienungshilfe-Dienst gefunden: $1 (installiert, ohne Angabe, ob aktiviert)",
      "Servizio di accessibilità trovato: $1 (installato, senza indicare se è attivato)",
      "Serviço de acessibilidade encontrado: $1 (instalado, sem indicar se está ativado)",
    ),
  ],
  [
    /^Found accessibility service: ("[^"]+") \(installed, not enabled\)/,
    t(
      "Servicio de accesibilidad encontrado: $1 (instalado, no activado)",
      "Accessibility service found: $1 (installed, not enabled)",
      "Service d’accessibilité trouvé : $1 (installé, non activé)",
      "Bedienungshilfe-Dienst gefunden: $1 (installiert, nicht aktiviert)",
      "Servizio di accessibilità trovato: $1 (installato, non attivato)",
      "Serviço de acessibilidade encontrado: $1 (instalado, não ativado)",
    ),
  ],
  [
    /^The accessibility dump states (\d+) installed services?, but (\d+) were found/,
    t(
      "El sistema declara $1 servicios de accesibilidad instalados, pero se encontraron $2",
      "The accessibility dump states $1 installed services, but $2 were found",
      "Le système déclare $1 services d’accessibilité installés, mais $2 ont été trouvés",
      "Das System meldet $1 installierte Bedienungshilfe-Dienste, gefunden wurden aber $2",
      "Il sistema dichiara $1 servizi di accessibilità installati, ma ne sono stati trovati $2",
      "O sistema declara $1 serviços de acessibilidade instalados, mas foram encontrados $2",
    ),
  ],
  [
    /^Certificate authority installed: /,
    t(
      "Autoridad de certificación instalada: ",
      "Certificate authority installed: ",
      "Autorité de certification installée : ",
      "Zertifizierungsstelle installiert: ",
      "Autorità di certificazione installata: ",
      "Autoridade de certificação instalada: ",
    ),
  ],
  [
    /^Certificate validation failure detected: /,
    t(
      "Fallo de validación de certificado detectado: ",
      "Certificate validation failure detected: ",
      "Échec de validation de certificat détecté : ",
      "Fehler bei der Zertifikatsprüfung erkannt: ",
      "Errore di convalida del certificato rilevato: ",
      "Falha de validação de certificado detetada: ",
    ),
  ],
  [
    /^Cryptographic self test failed/,
    t(
      "Falló la autocomprobación criptográfica",
      "Cryptographic self test failed",
      "L’autotest cryptographique a échoué",
      "Kryptografischer Selbsttest fehlgeschlagen",
      "Autotest crittografico non riuscito",
      "O autoteste criptográfico falhou",
    ),
  ],
  [
    /^Device wipe failure detected/,
    t(
      "Fallo de borrado del dispositivo detectado",
      "Device wipe failure detected",
      "Échec d’effacement de l’appareil détecté",
      "Fehler beim Löschen des Geräts erkannt",
      "Errore di cancellazione del dispositivo rilevato",
      "Falha ao apagar o dispositivo detetada",
    ),
  ],
  [
    /^Key integrity violation detected: /,
    t(
      "Violación de integridad de claves detectada: ",
      "Key integrity violation detected: ",
      "Violation de l’intégrité des clés détectée : ",
      "Verletzung der Schlüsselintegrität erkannt: ",
      "Violazione dell’integrità delle chiavi rilevata: ",
      "Violação da integridade das chaves detetada: ",
    ),
  ],
  [
    /^Detected downgrade of package (\S+) from vers (\S+) to vers (\S+)/,
    t(
      "Se instaló una versión anterior del paquete $1: de la $2 a la $3",
      "Detected downgrade of package $1 from version $2 to $3",
      "Rétrogradation du paquet $1 détectée : de la version $2 à la $3",
      "Herabstufung des Pakets $1 erkannt: von Version $2 auf $3",
      "Rilevato il ritorno a una versione precedente del pacchetto $1: dalla $2 alla $3",
      "Detetada a reversão do pacote $1: da versão $2 para a $3",
    ),
  ],
  [
    /^Detected uninstall of package (\S+)/,
    t(
      "Se desinstaló el paquete $1",
      "Detected uninstall of package $1",
      "Désinstallation du paquet $1 détectée",
      "Deinstallation des Pakets $1 erkannt",
      "Rilevata la disinstallazione del pacchetto $1",
      "Detetada a desinstalação do pacote $1",
    ),
  ],
  [
    /^Found a known malicious domain in LocationD entry /,
    t(
      "Dominio malicioso conocido en una entrada de localización: ",
      "Known malicious domain in a location entry: ",
      "Domaine malveillant connu dans une entrée de localisation : ",
      "Bekannte schädliche Domain in einem Standorteintrag: ",
      "Dominio dannoso noto in una voce di localizzazione: ",
      "Domínio malicioso conhecido numa entrada de localização: ",
    ),
  ],
  [
    /^Found a suspicious file path in LocationD entry /,
    t(
      "Ruta de archivo sospechosa en una entrada de localización: ",
      "Suspicious file path in a location entry: ",
      "Chemin de fichier suspect dans une entrée de localisation : ",
      "Verdächtiger Dateipfad in einem Standorteintrag: ",
      "Percorso di file sospetto in una voce di localizzazione: ",
      "Caminho de ficheiro suspeito numa entrada de localização: ",
    ),
  ],
  [
    /^Found a suspicious process name in LocationD entry /,
    t(
      "Nombre de proceso sospechoso en una entrada de localización: ",
      "Suspicious process name in a location entry: ",
      "Nom de processus suspect dans une entrée de localisation : ",
      "Verdächtiger Prozessname in einem Standorteintrag: ",
      "Nome di processo sospetto in una voce di localizzazione: ",
      "Nome de processo suspeito numa entrada de localização: ",
    ),
  ],
  [
    /^Found an ID Status Cache entry with suspicious patterns: /,
    t(
      "Entrada sospechosa en la caché de identidades de iMessage y FaceTime: ",
      "Suspicious entry in the iMessage and FaceTime identity cache: ",
      "Entrée suspecte dans le cache d’identités d’iMessage et FaceTime : ",
      "Verdächtiger Eintrag im Identitätscache von iMessage und FaceTime: ",
      "Voce sospetta nella cache delle identità di iMessage e FaceTime: ",
      "Entrada suspeita na cache de identidades do iMessage e FaceTime: ",
    ),
  ],
  [
    /^Found HTTP redirect between suspicious domains: /,
    t(
      "Redirección entre dominios sospechosos: ",
      "Redirect between suspicious domains: ",
      "Redirection entre domaines suspects : ",
      "Weiterleitung zwischen verdächtigen Domains: ",
      "Reindirizzamento tra domini sospetti: ",
      "Redirecionamento entre domínios suspeitos: ",
    ),
  ],
  [
    /^Redirect took less than a second! \((\d+) milliseconds\)/,
    t(
      "La redirección tardó menos de un segundo ($1 milisegundos)",
      "The redirect took less than a second ($1 milliseconds)",
      "La redirection a pris moins d’une seconde ($1 millisecondes)",
      "Die Weiterleitung dauerte weniger als eine Sekunde ($1 Millisekunden)",
      "Il reindirizzamento ha richiesto meno di un secondo ($1 millisecondi)",
      "O redirecionamento demorou menos de um segundo ($1 milissegundos)",
    ),
  ],
  [
    /^Found manipulated process entry (\S+?)(?:\. Entry on (.+?))?(?= \||$)/,
    t(
      "Entrada de proceso manipulada: $1 $2",
      "Manipulated process entry: $1 $2",
      "Entrée de processus manipulée : $1 $2",
      "Manipulierter Prozesseintrag: $1 $2",
      "Voce di processo manipolata: $1 $2",
      "Entrada de processo manipulada: $1 $2",
    ),
  ],
  [
    /^Found process entry in ZPROCESS but not in ZLIVEUSAGE: (.+?) at /,
    t(
      "Proceso en el registro de uso de datos sin uso real anotado: $1 el ",
      "Process in the data-usage records without any recorded use: $1 on ",
      "Processus dans les relevés de données sans utilisation enregistrée : $1 le ",
      "Prozess in den Datennutzungseinträgen ohne erfasste Nutzung: $1 am ",
      "Processo nei registri di utilizzo dei dati senza utilizzo registrato: $1 il ",
      "Processo nos registos de utilização de dados sem utilização registada: $1 em ",
    ),
  ],
  [
    /^Potentially suspicious crash in process '([^']+)' running as UID '([^']+)' in tombstone '([^']+)' at (\S+)/,
    t(
      "Cierre inesperado posiblemente sospechoso del proceso «$1» (usuario $2, informe $3) el $4",
      "Potentially suspicious crash of process '$1' (user $2, report $3) on $4",
      "Plantage potentiellement suspect du processus « $1 » (utilisateur $2, rapport $3) le $4",
      "Möglicherweise verdächtiger Absturz des Prozesses „$1“ (Nutzer $2, Bericht $3) am $4",
      "Arresto potenzialmente sospetto del processo «$1» (utente $2, rapporto $3) il $4",
      "Falha potencialmente suspeita do processo «$1» (utilizador $2, relatório $3) em $4",
    ),
  ],
  [
    /^Potential Quadream exploit event identified: /,
    t(
      "Posible evento del exploit de Quadream: ",
      "Possible Quadream exploit event: ",
      "Événement possible de l’exploit de Quadream : ",
      "Mögliches Ereignis des Quadream-Exploits: ",
      "Possibile evento dell’exploit di Quadream: ",
      "Possível evento do exploit da Quadream: ",
    ),
  ],
  [
    /^Suspicious iMessage attachment (\S+) on /,
    t(
      "Adjunto de iMessage sospechoso $1 el ",
      "Suspicious iMessage attachment $1 on ",
      "Pièce jointe iMessage suspecte $1 le ",
      "Verdächtiger iMessage-Anhang $1 am ",
      "Allegato iMessage sospetto $1 il ",
      "Anexo do iMessage suspeito $1 em ",
    ),
  ],
  [
    /^System partition (\S+) is mounted as read-write \(rw\)\. This may indicate system modifications\./,
    t(
      "La partición del sistema $1 está montada en lectura y escritura: puede indicar que el sistema se modificó.",
      "System partition $1 is mounted read-write: the system may have been modified.",
      "La partition système $1 est montée en lecture-écriture : le système a peut-être été modifié.",
      "Die Systempartition $1 ist mit Schreibzugriff eingehängt: Das System wurde möglicherweise verändert.",
      "La partizione di sistema $1 è montata in lettura e scrittura: il sistema potrebbe essere stato modificato.",
      "A partição do sistema $1 está montada em leitura e escrita: o sistema pode ter sido modificado.",
    ),
  ],
  [
    /^Root detected \/system partition is mounted as read-write \(rw\)/,
    t(
      "Root detectado: la partición /system está montada en lectura y escritura",
      "Root detected: the /system partition is mounted read-write",
      "Root détecté : la partition /system est montée en lecture-écriture",
      "Root erkannt: Die Partition /system ist mit Schreibzugriff eingehängt",
      "Root rilevato: la partizione /system è montata in lettura e scrittura",
      "Root detetado: a partição /system está montada em leitura e escrita",
    ),
  ],
  [
    /^Lockdown mode disabled/,
    t(
      "Modo de Aislamiento desactivado",
      "Lockdown Mode off",
      "Mode Isolement désactivé",
      "Blockierungsmodus aus",
      "Modalità di isolamento disattivata",
      "Modo de Bloqueio desativado",
    ),
  ],
  [
    /^Lockdown mode enabled/,
    t(
      "Modo de Aislamiento activado",
      "Lockdown Mode on",
      "Mode Isolement activé",
      "Blockierungsmodus an",
      "Modalità di isolamento attivata",
      "Modo de Bloqueio ativado",
    ),
  ],
  [
    /^file in the iPhone backup: /,
    t(
      "archivo en la copia del iPhone: ",
      "file in the iPhone backup: ",
      "fichier dans la copie de l’iPhone : ",
      "Datei in der Kopie des iPhone: ",
      "file nella copia dell’iPhone: ",
      "ficheiro na cópia do iPhone: ",
    ),
  ],
  [
    /^Private DNS uses (\S+): (.+)$/,
    t(
      "El DNS privado usa $1: $2",
      "Private DNS uses $1: $2",
      "Le DNS privé utilise $1 : $2",
      "Das private DNS nutzt $1: $2",
      "Il DNS privato usa $1: $2",
      "O DNS privado usa $1: $2",
    ),
  ],
  [
    /; seen (\d+) more time\(s\)$/,
    t(
      "; visto {1?1 vez más|$1 veces más}",
      "; seen {1?1 more time|$1 more times}",
      " ; vu {1?1 fois de plus|$1 fois de plus}",
      "; {1?1 weiteres Mal|$1 weitere Male} gesehen",
      "; visto {1?1 altra volta|altre $1 volte}",
      "; visto {1?mais 1 vez|mais $1 vezes}",
    ),
  ],
  [
    /^(.+): a program ran where iOS stages Apple's own services, without Apple's system signature$/,
    t(
      "$1: un programa se ejecutó donde iOS prepara los servicios propios de Apple, sin la firma de sistema de Apple",
      "$1: a program ran where iOS stages Apple’s own services, without Apple’s system signature",
      "$1 : un programme s’est exécuté là où iOS prépare les services propres d’Apple, sans la signature système d’Apple",
      "$1: ein Programm lief dort, wo iOS Apples eigene Dienste bereitstellt, ohne Apples Systemsignatur",
      "$1: un programma è stato eseguito dove iOS prepara i servizi propri di Apple, senza la firma di sistema di Apple",
      "$1: um programa foi executado onde o iOS prepara os serviços da própria Apple, sem a assinatura de sistema da Apple",
    ),
  ],
  [
    /^Configuration profile "(.+?)" from (.+?) \(([^()]*)\), installed (\S+): (.+)$/,
    t(
      "Perfil de configuración «$1» de $2 ($3), instalado el $4: $5",
      'Configuration profile "$1" from $2 ($3), installed $4: $5',
      "Profil de configuration « $1 » de $2 ($3), installé le $4 : $5",
      "Konfigurationsprofil „$1“ von $2 ($3), installiert am $4: $5",
      "Profilo di configurazione «$1» di $2 ($3), installato il $4: $5",
      "Perfil de configuração «$1» de $2 ($3), instalado em $4: $5",
    ),
  ],
  [
    /^Configuration profile "(.+?)" from (.+?) \(([^()]*)\): (.+)$/,
    t(
      "Perfil de configuración «$1» de $2 ($3): $4",
      'Configuration profile "$1" from $2 ($3): $4',
      "Profil de configuration « $1 » de $2 ($3) : $4",
      "Konfigurationsprofil „$1“ von $2 ($3): $4",
      "Profilo di configurazione «$1» di $2 ($3): $4",
      "Perfil de configuração «$1» de $2 ($3): $4",
    ),
  ],
  [
    /^Configuration profile "(.+?)" \(([^()]*)\), installed (\S+): (.+)$/,
    t(
      "Perfil de configuración «$1» ($2), instalado el $3: $4",
      'Configuration profile "$1" ($2), installed $3: $4',
      "Profil de configuration « $1 » ($2), installé le $3 : $4",
      "Konfigurationsprofil „$1“ ($2), installiert am $3: $4",
      "Profilo di configurazione «$1» ($2), installato il $3: $4",
      "Perfil de configuração «$1» ($2), instalado em $3: $4",
    ),
  ],
  [
    /^Configuration profile "(.+?)" \(([^()]*)\): (.+)$/,
    t(
      "Perfil de configuración «$1» ($2): $3",
      'Configuration profile "$1" ($2): $3',
      "Profil de configuration « $1 » ($2) : $3",
      "Konfigurationsprofil „$1“ ($2): $3",
      "Profilo di configurazione «$1» ($2): $3",
      "Perfil de configuração «$1» ($2): $3",
    ),
  ],
  [
    /^Attachment folders of Messages were emptied on (\S+) \((.+?)\): (.+)$/,
    t(
      "Las carpetas de adjuntos de Mensajes se vaciaron el $1 ($2): $3",
      "Attachment folders of Messages were emptied on $1 ($2): $3",
      "Des dossiers de pièces jointes de Messages ont été vidés le $1 ($2) : $3",
      "Anhangsordner von Nachrichten wurden am $1 geleert ($2): $3",
      "Le cartelle degli allegati di Messaggi sono state svuotate il $1 ($2): $3",
      "As pastas de anexos de Mensagens foram esvaziadas em $1 ($2): $3",
    ),
  ],
  [
    /([\w.-]{1,128}), which reads Messages, crashed just before/g,
    t(
      "$1, que lee los mensajes, había fallado justo antes",
      "$1, which reads Messages, crashed just before",
      "$1, qui lit les messages, avait planté juste avant",
      "$1, das die Nachrichten liest, war kurz zuvor abgestürzt",
      "$1, che legge i messaggi, si era arrestato poco prima",
      "$1, que lê as mensagens, tinha falhado logo antes",
    ),
  ],
  [
    /([\w.-]{1,128}), a program iOS attributes to no service and does not have, used the network just after/g,
    t(
      "$1, un programa que iOS no atribuye a ningún servicio y que no tiene, usó la red justo después",
      "$1, a program iOS attributes to no service and does not have, used the network just after",
      "$1, un programme qu’iOS n’attribue à aucun service et qu’il n’a pas, a utilisé le réseau juste après",
      "$1, ein Programm, das iOS keinem Dienst zuordnet und nicht hat, nutzte kurz danach das Netz",
      "$1, un programma che iOS non attribuisce a nessun servizio e che non ha, ha usato la rete subito dopo",
      "$1, um programa que o iOS não atribui a nenhum serviço e que não tem, usou a rede logo depois",
    ),
  ],
  [
    /([\w.-]{1,128}), a program iOS attributes to no service and does not have, used the network just before/g,
    t(
      "$1, un programa que iOS no atribuye a ningún servicio y que no tiene, usó la red justo antes",
      "$1, a program iOS attributes to no service and does not have, used the network just before",
      "$1, un programme qu’iOS n’attribue à aucun service et qu’il n’a pas, a utilisé le réseau juste avant",
      "$1, ein Programm, das iOS keinem Dienst zuordnet und nicht hat, nutzte kurz davor das Netz",
      "$1, un programma che iOS non attribuisce a nessun servizio e che non ha, ha usato la rete subito prima",
      "$1, um programa que o iOS não atribui a nenhum serviço e que não tem, usou a rede logo antes",
    ),
  ],
  [
    /: a program that used the network on (\S+), attributed by iOS to no service, is named like the iOS program (\S+), and no iOS program has its name \(([^)]+)\)/,
    t(
      ": un programa que usó la red el $1, sin servicio atribuido por iOS, se llama casi como el programa de iOS $2, y ningún programa de iOS tiene su nombre ($3)",
      ": a program that used the network on $1, attributed by iOS to no service, is named like the iOS program $2, and no iOS program has its name ($3)",
      " : un programme qui a utilisé le réseau le $1, attribué par iOS à aucun service, porte presque le nom du programme d’iOS $2, et aucun programme d’iOS n’a son nom ($3)",
      ": ein Programm, das am $1 das Netz nutzte und das iOS keinem Dienst zuordnet, heißt fast wie das iOS-Programm $2, und kein iOS-Programm trägt seinen Namen ($3)",
      ": un programma che ha usato la rete il $1, non attribuito da iOS a nessun servizio, si chiama quasi come il programma di iOS $2, e nessun programma di iOS ha il suo nome ($3)",
      ": um programa que usou a rede em $1, sem serviço atribuído pelo iOS, tem quase o nome do programa do iOS $2, e nenhum programa do iOS tem o seu nome ($3)",
    ),
  ],
  [
    /: a program that used the network from (\S+) to (\S+), attributed by iOS to no service, is named like the iOS program (\S+), and no iOS program has its name \(([^)]+)\)/,
    t(
      ": un programa que usó la red entre el $1 y el $2, sin servicio atribuido por iOS, se llama casi como el programa de iOS $3, y ningún programa de iOS tiene su nombre ($4)",
      ": a program that used the network from $1 to $2, attributed by iOS to no service, is named like the iOS program $3, and no iOS program has its name ($4)",
      " : un programme qui a utilisé le réseau entre le $1 et le $2, attribué par iOS à aucun service, porte presque le nom du programme d’iOS $3, et aucun programme d’iOS n’a son nom ($4)",
      ": ein Programm, das zwischen $1 und $2 das Netz nutzte und das iOS keinem Dienst zuordnet, heißt fast wie das iOS-Programm $3, und kein iOS-Programm trägt seinen Namen ($4)",
      ": un programma che ha usato la rete tra il $1 e il $2, non attribuito da iOS a nessun servizio, si chiama quasi come il programma di iOS $3, e nessun programma di iOS ha il suo nome ($4)",
      ": um programa que usou a rede entre $1 e $2, sem serviço atribuído pelo iOS, tem quase o nome do programa do iOS $3, e nenhum programa do iOS tem o seu nome ($4)",
    ),
  ],
  [
    /: a program that used the network, attributed by iOS to no service, is named like the iOS program (\S+), and no iOS program has its name \(([^)]+)\)/,
    t(
      ": un programa que usó la red, sin servicio atribuido por iOS, se llama casi como el programa de iOS $1, y ningún programa de iOS tiene su nombre ($2)",
      ": a program that used the network, attributed by iOS to no service, is named like the iOS program $1, and no iOS program has its name ($2)",
      " : un programme qui a utilisé le réseau, attribué par iOS à aucun service, porte presque le nom du programme d’iOS $1, et aucun programme d’iOS n’a son nom ($2)",
      ": ein Programm, das das Netz nutzte und das iOS keinem Dienst zuordnet, heißt fast wie das iOS-Programm $1, und kein iOS-Programm trägt seinen Namen ($2)",
      ": un programma che ha usato la rete, non attribuito da iOS a nessun servizio, si chiama quasi come il programma di iOS $1, e nessun programma di iOS ha il suo nome ($2)",
      ": um programa que usou a rede, sem serviço atribuído pelo iOS, tem quase o nome do programa do iOS $1, e nenhum programa do iOS tem o seu nome ($2)",
    ),
  ],
  [
    /: an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools \(its code is in (.+)\)$/,
    t(
      ": una app instalada en el móvil falta en la lista de apps instaladas que Android da a las apps y herramientas (su código está en $1)",
      ": an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools (its code is in $1)",
      " : une application installée sur le téléphone manque dans la liste des applications installées qu’Android donne aux applications et aux outils (son code est dans $1)",
      ": eine auf dem Gerät installierte App fehlt in der Liste installierter Apps, die Android Apps und Werkzeugen gibt (ihr Code liegt in $1)",
      ": un’app installata sul telefono manca dall’elenco delle app installate che Android fornisce ad app e strumenti (il suo codice è in $1)",
      ": uma app instalada no telemóvel falta na lista de apps instaladas que o Android dá às apps e ferramentas (o seu código está em $1)",
    ),
  ],
  [
    /: an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools$/,
    t(
      ": una app instalada en el móvil falta en la lista de apps instaladas que Android da a las apps y herramientas",
      ": an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools",
      " : une application installée sur le téléphone manque dans la liste des applications installées qu’Android donne aux applications et aux outils",
      ": eine auf dem Gerät installierte App fehlt in der Liste installierter Apps, die Android Apps und Werkzeugen gibt",
      ": un’app installata sul telefono manca dall’elenco delle app installate che Android fornisce ad app e strumenti",
      ": uma app instalada no telemóvel falta na lista de apps instaladas que o Android dá às apps e ferramentas",
    ),
  ],
  [
    /, at (\d+) addresses \(/,
    t(
      ", en $1 direcciones (",
      ", at $1 addresses (",
      ", à $1 adresses (",
      ", an $1 Adressen (",
      ", in $1 indirizzi (",
      ", em $1 endereços (",
    ),
  ],
  [
    /: crashed with a pointer authentication failure on (\S+)/,
    t(
      ": falló por un error de autenticación de punteros el $1",
      ": crashed with a pointer authentication failure on $1",
      " : a planté sur un échec d’authentification de pointeur le $1",
      ": stürzte am $1 mit einem Fehler der Zeigerauthentifizierung ab",
      ": si è arrestato per un errore di autenticazione dei puntatori il $1",
      ": falhou por um erro de autenticação de ponteiros em $1",
    ),
  ],
  [
    /: crashed with a pointer authentication failure$/,
    t(
      ": falló por un error de autenticación de punteros",
      ": crashed with a pointer authentication failure",
      " : a planté sur un échec d’authentification de pointeur",
      ": stürzte mit einem Fehler der Zeigerauthentifizierung ab",
      ": si è arrestato per un errore di autenticazione dei puntatori",
      ": falhou por um erro de autenticação de ponteiros",
    ),
  ],
  [
    /the kernel's code-signing protections were off for (\d+) process\(es\)/,
    t(
      "las protecciones de firma de código del núcleo estaban desactivadas en {1?un proceso|$1 procesos}",
      "the kernel’s code-signing protections were off for {1?one process|$1 processes}",
      "les protections de signature de code du noyau étaient désactivées pour {1?un processus|$1 processus}",
      "die Codesignatur-Schutzmechanismen des Kernels waren für {1?einen Prozess|$1 Prozesse} ausgeschaltet",
      "le protezioni di firma del codice del kernel erano disattivate per {1?un processo|$1 processi}",
      "as proteções de assinatura de código do kernel estavam desativadas em {1?um processo|$1 processos}",
    ),
  ],
  [
    /: an app process ran with user ID (\d+) \(([^)]+)\), which belongs to no app in the list of installed apps nor in the system's records/,
    t(
      ": un proceso de app se ejecutó con el identificador de usuario $1 ($2), que no pertenece a ninguna app de la lista de apps instaladas ni de los registros del sistema",
      ": an app process ran with user ID $1 ($2), which belongs to no app in the list of installed apps nor in the system’s records",
      " : un processus d’application a tourné avec l’identifiant utilisateur $1 ($2), qui n’appartient à aucune application de la liste des applications installées ni des registres du système",
      ": ein App-Prozess lief mit der Nutzerkennung $1 ($2), die zu keiner App in der Liste der installierten Apps oder in den Einträgen des Systems gehört",
      ": un processo di un’app è stato eseguito con l’ID utente $1 ($2), che non appartiene a nessuna app dell’elenco delle app installate né dei registri del sistema",
      ": um processo de app foi executado com o identificador de utilizador $1 ($2), que não pertence a nenhuma app da lista de apps instaladas nem dos registos do sistema",
    ),
  ],
  [
    /: a process ran as root, the system administrator, inside an app's sandbox \(([^)]+)\), which Android never allows/,
    t(
      ": un proceso se ejecutó como root, el administrador del sistema, dentro del aislamiento de una app ($1), algo que Android nunca permite",
      ": a process ran as root, the system administrator, inside an app’s sandbox ($1), which Android never allows",
      " : un processus a tourné en root, l’administrateur du système, dans le bac à sable d’une application ($1), ce qu’Android ne permet jamais",
      ": ein Prozess lief als Root, der Systemadministrator, in der Sandbox einer App ($1), was Android nie erlaubt",
      ": un processo è stato eseguito come root, l’amministratore del sistema, nella sandbox di un’app ($1), cosa che Android non consente mai",
      ": um processo foi executado como root, o administrador do sistema, dentro do isolamento de uma app ($1), algo que o Android nunca permite",
    ),
  ],
  [
    /: a system process \(([^,]+), user ([^)]+)\) ran a program from (.+?), where Android keeps no system code/,
    t(
      ": un proceso del sistema ($1, usuario $2) ejecutó un programa desde $3, donde Android no guarda código del sistema",
      ": a system process ($1, user $2) ran a program from $3, where Android keeps no system code",
      " : un processus système ($1, utilisateur $2) a lancé un programme depuis $3, où Android ne garde aucun code système",
      ": ein Systemprozess ($1, Nutzer $2) startete ein Programm aus $3, wo Android keinen Systemcode ablegt",
      ": un processo di sistema ($1, utente $2) ha eseguito un programma $3, dove Android non tiene codice di sistema",
      ": um processo do sistema ($1, utilizador $2) executou um programa a partir $3, onde o Android não guarda código do sistema",
    ),
  ],
  [
    /: an app installed outside the system runs with the identity of Android's own system \(user ID (\d+)\)/,
    t(
      ": una app instalada fuera del sistema se ejecuta con la identidad del propio Android (ID de usuario $1)",
      ": an app installed outside the system runs with the identity of Android’s own system (user ID $1)",
      " : une application installée hors du système s’exécute avec l’identité d’Android lui-même (identifiant utilisateur $1)",
      ": eine außerhalb des Systems installierte App läuft mit der Identität von Android selbst (Benutzer-ID $1)",
      ": un’app installata fuori dal sistema viene eseguita con l’identità di Android stesso (ID utente $1)",
      ": uma app instalada fora do sistema é executada com a identidade do próprio Android (ID de utilizador $1)",
    ),
  ],
  [
    /wrote (\d+) entries to the system log from (\S+) to (\S+)/,
    t(
      "escribió $1 {1?entrada|entradas} en el registro del sistema entre el $2 y el $3",
      "wrote $1 {1?entry|entries} to the system log from $2 to $3",
      "a écrit $1 {1?entrée|entrées} dans le journal du système entre le $2 et le $3",
      "schrieb $1 {1?Eintrag|Einträge} ins Systemprotokoll zwischen $2 und $3",
      "ha scritto $1 {1?voce|voci} nel registro di sistema tra il $2 e il $3",
      "escreveu $1 {1?entrada|entradas} no registo do sistema entre $2 e $3",
    ),
  ],
  [
    /system log, program that ran between (\S+) and (\S+)/,
    t(
      "registro del sistema, programa que se ejecutó entre el $1 y el $2",
      "system log, program that ran between $1 and $2",
      "journal du système, programme exécuté entre le $1 et le $2",
      "Systemprotokoll, Programm, das zwischen $1 und $2 lief",
      "registro di sistema, programma eseguito tra il $1 e il $2",
      "registo do sistema, programa executado entre $1 e $2",
    ),
  ],
  [
    /^iOS (\S+) is installed; Apple's latest security update for it is iOS (\S+) \((\S+)\), and (\d+) exploited vulnerabilities have been fixed since$/,
    t(
      "Está instalado iOS $1; la última actualización de seguridad de Apple para él es iOS $2 ($3), y desde entonces {4?se ha corregido $4 vulnerabilidad explotada|se han corregido $4 vulnerabilidades explotadas}",
      "iOS $1 is installed; Apple's latest security update for it is iOS $2 ($3), and $4 exploited {4?vulnerability has|vulnerabilities have} been fixed since",
      "iOS $1 est installé ; la dernière mise à jour de sécurité d’Apple pour cette version est iOS $2 ($3), et $4 {4?vulnérabilité exploitée a été corrigée|vulnérabilités exploitées ont été corrigées} depuis",
      "iOS $1 ist installiert; Apples neuestes Sicherheitsupdate dafür ist iOS $2 ($3), und seitdem {4?wurde $4 ausgenutzte Schwachstelle|wurden $4 ausgenutzte Schwachstellen} behoben",
      "È installato iOS $1; l’ultimo aggiornamento di sicurezza di Apple è iOS $2 ($3), e da allora {4?è stata corretta $4 vulnerabilità sfruttata|sono state corrette $4 vulnerabilità sfruttate}",
      "Está instalado o iOS $1; a última atualização de segurança da Apple para ele é o iOS $2 ($3), e desde então {4?foi corrigida $4 vulnerabilidade explorada|foram corrigidas $4 vulnerabilidades exploradas}",
    ),
  ],
  [
    /^iOS (\S+) is installed; Apple's latest security update for it is iOS (\S+) \((\S+)\)$/,
    t(
      "Está instalado iOS $1; la última actualización de seguridad de Apple para él es iOS $2 ($3)",
      "iOS $1 is installed; Apple's latest security update for it is iOS $2 ($3)",
      "iOS $1 est installé ; la dernière mise à jour de sécurité d’Apple pour cette version est iOS $2 ($3)",
      "iOS $1 ist installiert; Apples neuestes Sicherheitsupdate dafür ist iOS $2 ($3)",
      "È installato iOS $1; l’ultimo aggiornamento di sicurezza di Apple è iOS $2 ($3)",
      "Está instalado o iOS $1; a última atualização de segurança da Apple para ele é o iOS $2 ($3)",
    ),
  ],
  [
    /^iOS (\S+) no longer receives security updates from Apple$/,
    t(
      "iOS $1 ya no recibe actualizaciones de seguridad de Apple",
      "iOS $1 no longer receives security updates from Apple",
      "iOS $1 ne reçoit plus de mises à jour de sécurité d’Apple",
      "iOS $1 erhält keine Sicherheitsupdates von Apple mehr",
      "iOS $1 non riceve più aggiornamenti di sicurezza da Apple",
      "O iOS $1 já não recebe atualizações de segurança da Apple",
    ),
  ],
  [
    /^Security patch (\S+), (\d+) days older than Google's latest bulletin \((\S+)\), and (\d+) exploited vulnerabilities have been fixed since$/,
    t(
      "Parche de seguridad $1, $2 días más antiguo que el último boletín de Google ($3), y desde entonces {4?se ha corregido $4 vulnerabilidad explotada|se han corregido $4 vulnerabilidades explotadas}",
      "Security patch $1, $2 days older than Google's latest bulletin ($3), and $4 exploited {4?vulnerability has|vulnerabilities have} been fixed since",
      "Correctif de sécurité $1, $2 jours plus ancien que le dernier bulletin de Google ($3), et $4 {4?vulnérabilité exploitée a été corrigée|vulnérabilités exploitées ont été corrigées} depuis",
      "Sicherheitspatch $1, $2 Tage älter als Googles neuestes Bulletin ($3), und seitdem {4?wurde $4 ausgenutzte Schwachstelle|wurden $4 ausgenutzte Schwachstellen} behoben",
      "Patch di sicurezza $1, $2 giorni più vecchio dell’ultimo bollettino di Google ($3), e da allora {4?è stata corretta $4 vulnerabilità sfruttata|sono state corrette $4 vulnerabilità sfruttate}",
      "Patch de segurança $1, $2 dias mais antigo do que o último boletim da Google ($3), e desde então {4?foi corrigida $4 vulnerabilidade explorada|foram corrigidas $4 vulnerabilidades exploradas}",
    ),
  ],
  [
    /^Security patch (\S+), (\d+) days older than Google's latest bulletin \((\S+)\)$/,
    t(
      "Parche de seguridad $1, $2 días más antiguo que el último boletín de Google ($3)",
      "Security patch $1, $2 days older than Google's latest bulletin ($3)",
      "Correctif de sécurité $1, $2 jours plus ancien que le dernier bulletin de Google ($3)",
      "Sicherheitspatch $1, $2 Tage älter als Googles neuestes Bulletin ($3)",
      "Patch di sicurezza $1, $2 giorni più vecchio dell’ultimo bollettino di Google ($3)",
      "Patch de segurança $1, $2 dias mais antigo do que o último boletim da Google ($3)",
    ),
  ],
  [
    /^Apple warning about state-sponsored attack received on (.+)$/,
    t(
      "Aviso de Apple de un ataque dirigido recibido el $1",
      "Apple warning about a targeted attack received on $1",
      "Avis d’Apple d’une attaque ciblée reçu le $1",
      "Apple-Warnung vor einem gezielten Angriff erhalten am $1",
      "Avviso di Apple di un attacco mirato ricevuto il $1",
      "Aviso da Apple de um ataque dirigido recebido em $1",
    ),
  ],
  [
    /, (\d+) connections \(port (\d+)\) about every (\d+) seconds$/,
    t(
      ", $1 conexiones (puerto $2) cada $3 segundos aproximadamente",
      ", $1 connections (port $2) about every $3 seconds",
      ", $1 connexions (port $2) environ toutes les $3 secondes",
      ", $1 Verbindungen (Port $2) etwa alle $3 Sekunden",
      ", $1 connessioni (porta $2) circa ogni $3 secondi",
      ", $1 ligações (porta $2) a cada $3 segundos, aproximadamente",
    ),
  ],
  [
    /delayed (\d+) reboot\(s\) in shutdown\.log/g,
    t(
      "reinicios retrasados en shutdown.log: $1",
      "delayed {1?a reboot|$1 reboots} in shutdown.log",
      "redémarrages retardés dans shutdown.log : $1",
      "verzögerte Neustarts in shutdown.log: $1",
      "riavvii ritardati in shutdown.log: $1",
      "reinícios atrasados em shutdown.log: $1",
    ),
  ],
  [
    /crashed (\d+) time\(s\)/g,
    t(
      "fallos registrados: $1",
      "crashed {1?once|$1 times}",
      "plantages : $1",
      "Abstürze: $1",
      "arresti anomali: $1",
      "falhas registadas: $1",
    ),
  ],
  [
    /^(\d+) crashes of the services that process incoming iMessages \((.+?)\) between (\S+) and (\S+)$/,
    t(
      "$1 {1?fallo|fallos} de los servicios que procesan los iMessage entrantes ($2) entre el $3 y el $4",
      "$1 {1?crash|crashes} of the services that process incoming iMessages ($2) between $3 and $4",
      "$1 {1?plantage|plantages} des services qui traitent les iMessage entrants ($2) entre le $3 et le $4",
      "$1 {1?Absturz|Abstürze} der Dienste, die eingehende iMessages verarbeiten ($2), zwischen $3 und $4",
      "$1 {1?arresto|arresti} dei servizi che elaborano gli iMessage in arrivo ($2) tra il $3 e il $4",
      "$1 {1?falha|falhas} dos serviços que processam os iMessage recebidos ($2) entre $3 e $4",
    ),
  ],
  [
    /internationalised domain (\S+) imitates (\S+) with look-alike letters/,
    t(
      "el dominio internacionalizado $1 imita a $2 con letras parecidas",
      "internationalised domain $1 imitates $2 with look-alike letters",
      "le domaine internationalisé $1 imite $2 avec des lettres semblables",
      "die internationalisierte Domain $1 ahmt $2 mit ähnlichen Buchstaben nach",
      "il dominio internazionalizzato $1 imita $2 con lettere simili",
      "o domínio internacionalizado $1 imita $2 com letras semelhantes",
    ),
  ],
  [
    /internationalised domain (\S+) mixes Latin letters with look-alike letters from another alphabet/,
    t(
      "el dominio internacionalizado $1 mezcla letras latinas con letras parecidas de otro alfabeto",
      "internationalised domain $1 mixes Latin letters with look-alike letters from another alphabet",
      "le domaine internationalisé $1 mélange des lettres latines et des lettres semblables d’un autre alphabet",
      "die internationalisierte Domain $1 mischt lateinische Buchstaben mit ähnlichen aus einem anderen Alphabet",
      "il dominio internazionalizzato $1 mescola lettere latine con lettere simili di un altro alfabeto",
      "o domínio internacionalizado $1 mistura letras latinas com letras semelhantes de outro alfabeto",
    ),
  ],
  [
    /(\S+) is used as a subdomain of (\S+), which (\S+) does not own/, // NOSONAR: short text written by the app
    t(
      "$1 se usa como subdominio de $2, que no pertenece a $3",
      "$1 is used as a subdomain of $2, which $3 does not own",
      "$1 est utilisé comme sous-domaine de $2, qui n’appartient pas à $3",
      "$1 wird als Subdomain von $2 verwendet, die nicht $3 gehört",
      "$1 è usato come sottodominio di $2, che non appartiene a $3",
      "$1 é usado como subdomínio de $2, que não pertence a $3",
    ),
  ],
  [
    /(\S+) combines the name (\S+) with other words but is not owned by \2/, // NOSONAR: short text written by the app
    t(
      "$1 combina el nombre $2 con otras palabras, pero no pertenece a $2",
      "$1 combines the name $2 with other words but is not owned by $2",
      "$1 associe le nom $2 à d’autres mots mais n’appartient pas à $2",
      "$1 verbindet den Namen $2 mit anderen Wörtern, gehört aber nicht $2",
      "$1 combina il nome $2 con altre parole ma non appartiene a $2",
      "$1 combina o nome $2 com outras palavras, mas não pertence a $2",
    ),
  ],
  [
    /(\S+) uses the name (\S+) on a domain \2 does not own/, // NOSONAR: short text written by the app
    t(
      "$1 usa el nombre $2 en un dominio que no pertenece a $2",
      "$1 uses the name $2 on a domain $2 does not own",
      "$1 utilise le nom $2 sur un domaine qui n’appartient pas à $2",
      "$1 verwendet den Namen $2 auf einer Domain, die nicht $2 gehört",
      "$1 usa il nome $2 su un dominio che non appartiene a $2",
      "$1 usa o nome $2 num domínio que não pertence a $2",
    ),
  ],
  [
    /(\S+) spells (\S+) with look-alike characters/, // NOSONAR: short text written by the app
    t(
      "$1 escribe $2 con caracteres parecidos",
      "$1 spells $2 with look-alike characters",
      "$1 écrit $2 avec des caractères semblables",
      "$1 schreibt $2 mit ähnlichen Zeichen",
      "$1 scrive $2 con caratteri simili",
      "$1 escreve $2 com caracteres semelhantes",
    ),
  ],
  [
    /(\S+) is one letter away from (\S+)/, // NOSONAR: short text written by the app
    t(
      "$1 se diferencia de $2 en una sola letra",
      "$1 is one letter away from $2",
      "$1 ne diffère de $2 que d’une lettre",
      "$1 unterscheidet sich nur durch einen Buchstaben von $2",
      "$1 differisce da $2 per una sola lettera",
      "$1 difere de $2 numa só letra",
    ),
  ],
  [
    /\. Seen (\d+) time\(s\) in (.+?) between (\S+) and (\S+), e\.g\. /,
    t(
      ". Apariciones: $1, en $2, entre el $3 y el $4. Ejemplo: ",
      ". Seen {1?once|$1 times} in $2 between $3 and $4, e.g. ",
      ". Occurrences : $1, dans $2, entre le $3 et le $4. Exemple : ",
      ". Vorkommen: $1, in $2, zwischen $3 und $4. Beispiel: ",
      ". Occorrenze: $1, in $2, tra il $3 e il $4. Esempio: ",
      ". Ocorrências: $1, em $2, entre $3 e $4. Exemplo: ",
    ),
  ],
  [
    /\. Seen (\d+) time\(s\) in (.+?) on (\S+), e\.g\. /,
    t(
      ". Apariciones: $1, en $2, el $3. Ejemplo: ",
      ". Seen {1?once|$1 times} in $2 on $3, e.g. ",
      ". Occurrences : $1, dans $2, le $3. Exemple : ",
      ". Vorkommen: $1, in $2, am $3. Beispiel: ",
      ". Occorrenze: $1, in $2, il $3. Esempio: ",
      ". Ocorrências: $1, em $2, em $3. Exemplo: ",
    ),
  ],
  [
    /\. Seen (\d+) time\(s\) in (.+?), e\.g\. /,
    t(
      ". Apariciones: $1, en $2. Ejemplo: ",
      ". Seen {1?once|$1 times} in $2, e.g. ",
      ". Occurrences : $1, dans $2. Exemple : ",
      ". Vorkommen: $1, in $2. Beispiel: ",
      ". Occorrenze: $1, in $2. Esempio: ",
      ". Ocorrências: $1, em $2. Exemplo: ",
    ),
  ],
  [
    /its records name (\S+) as installer, but the install was started from a computer/g,
    t(
      "su registro indica $1 como instalador, pero la instalación se inició desde un ordenador",
      "its records name $1 as installer, but the install was started from a computer",
      "ses informations indiquent $1 comme installateur, mais l’installation a été lancée depuis un ordinateur",
      "laut ihren Einträgen ist $1 der Installer, die Installation wurde aber von einem Computer gestartet",
      "i suoi dati indicano $1 come programma di installazione, ma l’installazione è stata avviata da un computer",
      "os seus registos indicam $1 como instalador, mas a instalação foi iniciada a partir de um computador",
    ),
  ],
  [
    /wakes the phone about (\d+) times a day but has never been on screen in the phone's usage records/g,
    t(
      "despierta el móvil unas $1 veces al día pero nunca ha estado en pantalla según el registro de uso del móvil",
      "wakes the phone about $1 times a day but has never been on screen in the phone’s usage records",
      "réveille le téléphone environ $1 fois par jour mais n’a jamais été à l’écran selon les statistiques d’utilisation du téléphone",
      "weckt das Telefon etwa $1-mal am Tag, war laut Nutzungsstatistik des Telefons aber nie auf dem Bildschirm",
      "riattiva il telefono circa $1 volte al giorno ma secondo le statistiche d’uso del telefono non è mai stata sullo schermo",
      "acorda o telemóvel cerca de $1 vezes por dia mas nunca esteve no ecrã segundo as estatísticas de utilização do telefone",
    ),
  ],
  [
    /wakes the phone about (\d+) times a day but has not been on screen for (\d+) days/g,
    t(
      "despierta el móvil unas $1 veces al día pero lleva $2 {2?día|días} sin estar en pantalla",
      "wakes the phone about $1 times a day but has not been on screen for $2 {2?day|days}",
      "réveille le téléphone environ $1 fois par jour mais n’a pas été à l’écran depuis $2 {2?jour|jours}",
      "weckt das Telefon etwa $1-mal am Tag, war aber seit $2 {2?Tag|Tagen} nicht auf dem Bildschirm",
      "riattiva il telefono circa $1 volte al giorno ma non è sullo schermo da $2 {2?giorno|giorni}",
      "acorda o telemóvel cerca de $1 vezes por dia mas não está no ecrã há $2 {2?dia|dias}",
    ),
  ],
  [
    /runs in the background but has not been on screen for (\d+) days/g,
    t(
      "funciona en segundo plano pero lleva $1 {1?día|días} sin estar en pantalla",
      "runs in the background but has not been on screen for $1 {1?day|days}",
      "fonctionne en arrière-plan mais n’a pas été à l’écran depuis $1 {1?jour|jours}",
      "läuft im Hintergrund, war aber seit $1 {1?Tag|Tagen} nicht auf dem Bildschirm",
      "funziona in background ma non è sullo schermo da $1 {1?giorno|giorni}",
      "funciona em segundo plano mas não está no ecrã há $1 {1?dia|dias}",
    ),
  ],
  [
    /while not on screen (\d+) min ago/g,
    t(
      "while not on screen hace $1 min",
      "while not on screen $1 min ago",
      "while not on screen il y a $1 min",
      "while not on screen vor $1 Min.",
      "while not on screen $1 min fa",
      "while not on screen há $1 min",
    ),
  ],
  [
    /while not on screen (\d+) h ago/g,
    t(
      "while not on screen hace $1 h",
      "while not on screen $1 h ago",
      "while not on screen il y a $1 h",
      "while not on screen vor $1 Std.",
      "while not on screen $1 h fa",
      "while not on screen há $1 h",
    ),
  ],
  [
    /while not on screen (\d+) days ago/g,
    t(
      "while not on screen hace $1 {1?día|días}",
      "while not on screen $1 {1?day|days} ago",
      "while not on screen il y a $1 {1?jour|jours}",
      "while not on screen vor $1 {1?Tag|Tagen}",
      "while not on screen $1 {1?giorno|giorni} fa",
      "while not on screen há $1 {1?dia|dias}",
    ),
  ],
];

/** Replace Enigm's own phrases inside an evidence line; data stays as it is. */
/**
 * Singular or plural by count: `{0?one|many}` in a template becomes `one`
 * when value 0 is exactly 1, `many` otherwise (`1 app sent` / `3 apps sent`).
 */
export function plural(template: string, values: readonly unknown[]) {
  return template.replace(
    /\{(\d)\?([^|{}]*)\|([^{}]*)\}/g,
    (_, i, one, many) => {
      const value = values[Number(i)];
      const single =
        (typeof value === "number" || typeof value === "string") &&
        String(value) === "1";
      return single ? one : many;
    },
  );
}

export function translateFragments(value: string, language: Language) {
  let out = value;
  // `$1`… in a pattern's template; `{1?one|many}` counts by the same group.
  for (const [pattern, tr] of [...MVT_PATTERNS, ...GAP_PATTERNS, ...PATTERNS])
    out = out.replace(pattern, (...m) => {
      const groups = m.slice(0, -2) as string[];
      return plural(tr[language], groups).replace(
        /\$(\d)/g,
        (_, d) => groups[Number(d)] ?? "",
      );
    });
  if (language === "en") return out;
  for (const [pattern, tr] of fragmentPatterns())
    out = out.replace(pattern, () => tr[language]);
  return out;
}

/** Each fragment as a pattern that matches it only as words: never inside a
 *  name, path or identifier (`com.apple.contacts` keeps its `contacts`). */
let compiled: Array<[RegExp, T]> | null = null;
function fragmentPatterns() {
  if (compiled) return compiled;
  const wordy = /[\p{L}\p{N}]/u;
  const escape = (text: string) =>
    text.replace(/[.*+?^${}()|[\]\\]/g, String.raw`\$&`);
  const before = String.raw`(?<![\p{L}\p{N}._/-])`;
  const after = String.raw`(?![\p{L}\p{N}_/-]|\.[\p{L}\p{N}])`;
  compiled = FRAGMENTS.map(([english, tr]) => {
    const head = wordy.test(english.at(0) ?? "") ? before : "";
    const tail = wordy.test(english.at(-1) ?? "") ? after : "";
    // Fixed strings from the table above, escaped before compiling.
    // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
    return [new RegExp(head + escape(english) + tail, "gu"), tr];
  });
  return compiled;
}

type Detail = [RegExp, T];
/** Check details of the new engines; {n} are the captured numbers. */
export const EXTRA_DETAILS: Record<string, Detail[]> = {
  ios_backup_traces: [
    [
      /^(\d+) programs that used the network checked for names imitating iOS programs; (\d+) attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; (\d+) attachments checked for documents disguised as images and Wallet passes holding WebP images\. (\d+) sign\(s\) of how spyware has worked\./,
      t(
        "{0} {0?programa que usó la red revisado|programas que usaron la red revisados} por si su nombre imitaba a uno de iOS; {1} {1?carpeta de adjuntos de Mensajes revisada|carpetas de adjuntos de Mensajes revisadas} por si {1?se vació|se vaciaron} junto a un fallo del servicio de mensajes o al uso de la red de un programa desconocido; {2} {2?adjunto revisado|adjuntos revisados} por si eran documentos disfrazados de imagen o pases de Wallet con imágenes WebP. {3} {3?indicio|indicios} de cómo ha actuado el spyware.",
        "{0} {0?program|programs} that used the network checked for names imitating iOS programs; {1} attachment {1?folder|folders} of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; {2} {2?attachment|attachments} checked for documents disguised as images and Wallet passes holding WebP images. {3} {3?sign|signs} of how spyware has worked.",
        "{0} {0?programme ayant utilisé le réseau vérifié|programmes ayant utilisé le réseau vérifiés} pour des noms imitant des programmes d’iOS ; {1} {1?dossier de pièces jointes de Messages vérifié|dossiers de pièces jointes de Messages vérifiés} pour un vidage à côté d’un plantage du service de messages ou de l’utilisation du réseau par un programme inconnu ; {2} {2?pièce jointe vérifiée|pièces jointes vérifiées} pour des documents déguisés en images et des cartes Wallet contenant des images WebP. {3} {3?indice|indices} de la façon dont les logiciels espions ont agi.",
        "{0} {0?Programm, das das Netz nutzte, auf Namen geprüft|Programme, die das Netz nutzten, auf Namen geprüft}, die iOS-Programme nachahmen; {1} {1?Anhangsordner|Anhangsordner} von Nachrichten darauf geprüft, ob sie neben einem Absturz des Nachrichtendienstes oder der Netznutzung eines unbekannten Programms geleert wurden; {2} {2?Anhang|Anhänge} auf als Bild getarnte Dokumente und Wallet-Pässe mit WebP-Bildern geprüft. {3} {3?Hinweis|Hinweise} darauf, wie Spyware vorgegangen ist.",
        "{0} {0?programma che ha usato la rete controllato|programmi che hanno usato la rete controllati} per nomi che imitano programmi di iOS; {1} {1?cartella di allegati di Messaggi controllata|cartelle di allegati di Messaggi controllate} per uno svuotamento accanto a un arresto del servizio di messaggi o all’uso della rete di un programma sconosciuto; {2} {2?allegato controllato|allegati controllati} per documenti travestiti da immagini e pass di Wallet con immagini WebP. {3} {3?indizio|indizi} di come ha agito lo spyware.",
        "{0} {0?programa que usou a rede verificado|programas que usaram a rede verificados} quanto a nomes que imitam programas do iOS; {1} {1?pasta de anexos de Mensagens verificada|pastas de anexos de Mensagens verificadas} quanto a ser esvaziada junto a uma falha do serviço de mensagens ou ao uso da rede por um programa desconhecido; {2} {2?anexo verificado|anexos verificados} quanto a documentos disfarçados de imagem e passes da Wallet com imagens WebP. {3} {3?indício|indícios} de como o spyware atuou.",
      ),
    ],
  ],
  android_hidden_apps: [
    [
      /^(\d+) apps of the system's records were missing from the list of installed apps, more than an app hiding itself leaves/,
      t(
        "{0} apps de los registros del sistema faltaban en la lista de apps instaladas, más de las que deja una app que se esconde: la lista parecía incompleta, así que no se valoraron las apps escondidas.",
        "{0} apps in the system’s records were missing from the list of installed apps, more than an app hiding itself leaves: the list looked incomplete, so hidden apps were not judged.",
        "{0} applications des registres du système manquaient dans la liste des applications installées, plus qu’une application qui se cache n’en laisse : la liste semblait incomplète, les applications cachées n’ont donc pas été évaluées.",
        "{0} Apps aus den Aufzeichnungen des Systems fehlten in der Liste installierter Apps, mehr als eine sich versteckende App hinterlässt: Die Liste schien unvollständig, daher wurden versteckte Apps nicht bewertet.",
        "{0} app dei registri di sistema mancavano dall’elenco delle app installate, più di quante ne lasci un’app che si nasconde: l’elenco sembrava incompleto, quindi le app nascoste non sono state valutate.",
        "{0} apps dos registos do sistema faltavam na lista de apps instaladas, mais do que deixa uma app que se esconde: a lista parecia incompleta, por isso as apps escondidas não foram avaliadas.",
      ),
    ],
  ],
  android_system_tampering: [
    [
      /^(\d+) apps in the system's records compared with the list of installed apps; the temporary folder of USB debugging \((\d+) entries\), the framework folders and the system partitions checked for programs that should not be there; Play Protect's settings and (\d+) disabled apps checked\. (\d+) sign\(s\) of tampering\./,
      t(
        "{0} {0?app de los registros del sistema comparada|apps de los registros del sistema comparadas} con la lista de apps instaladas; la carpeta temporal de la depuración USB ({1} {1?entrada|entradas}), las carpetas del framework y las particiones del sistema revisadas por si había programas que no deberían estar; revisados los ajustes de Play Protect y {2} {2?app desactivada|apps desactivadas}. {3} {3?indicio|indicios} de manipulación.",
        "{0} {0?app|apps} in the system’s records compared with the list of installed apps; the temporary folder of USB debugging ({1} {1?entry|entries}), the framework folders and the system partitions checked for programs that should not be there; Play Protect’s settings and {2} disabled {2?app|apps} checked. {3} {3?sign|signs} of tampering.",
        "{0} {0?application des registres du système comparée|applications des registres du système comparées} à la liste des applications installées ; dossier temporaire du débogage USB ({1} {1?entrée|entrées}), dossiers du framework et partitions système vérifiés pour des programmes qui ne devraient pas s’y trouver ; paramètres de Play Protect et {2} {2?application désactivée vérifiés|applications désactivées vérifiés}. {3} {3?indice|indices} de manipulation.",
        "{0} {0?App|Apps} aus den Aufzeichnungen des Systems mit der Liste installierter Apps verglichen; der temporäre Ordner des USB-Debuggings ({1} {1?Eintrag|Einträge}), die Framework-Ordner und die Systempartitionen auf Programme geprüft, die dort nicht sein sollten; die Einstellungen von Play Protect und {2} {2?deaktivierte App|deaktivierte Apps} geprüft. {3} {3?Hinweis|Hinweise} auf Manipulation.",
        "{0} {0?app dei registri di sistema confrontata|app dei registri di sistema confrontate} con l’elenco delle app installate; cartella temporanea del debug USB ({1} {1?voce|voci}), cartelle del framework e partizioni di sistema controllate per programmi che non dovrebbero esserci; controllate le impostazioni di Play Protect e {2} {2?app disattivata|app disattivate}. {3} {3?indizio|indizi} di manomissione.",
        "{0} {0?app dos registos do sistema comparada|apps dos registos do sistema comparadas} com a lista de apps instaladas; a pasta temporária da depuração USB ({1} {1?entrada|entradas}), as pastas do framework e as partições do sistema verificadas quanto a programas que não deviam estar lá; verificadas as definições do Play Protect e {2} {2?app desativada|apps desativadas}. {3} {3?indício|indícios} de manipulação.",
      ),
    ],
  ],
  ios_code_integrity: [
    [
      /^(\d+) running processes checked: their code signature, which process started each one, the code (\d+) of them were running and the (\d+) libraries they had loaded\. (\d+) sign\(s\) of code that is neither Apple's nor an installed app's\./,
      t(
        "{0} {0?proceso en ejecución revisado|procesos en ejecución revisados}: su firma de código, qué proceso inició cada uno, el código que ejecutaban {1} de ellos y {2} {2?biblioteca cargada|bibliotecas cargadas}. {3} {3?indicio|indicios} de código que no es de Apple ni de una app instalada.",
        "{0} running {0?process|processes} checked: code signature, which process started each one, the code {1} of them were running and the {2} {2?library|libraries} they had loaded. {3} {3?sign|signs} of code that is neither Apple’s nor an installed app’s.",
        "{0} processus en cours {0?vérifié|vérifiés} : signature du code, processus qui a lancé chacun, code qu’exécutaient {1} d’entre eux et {2} {2?bibliothèque chargée|bibliothèques chargées}. {3} {3?indice|indices} de code qui n’est ni d’Apple ni d’une application installée.",
        "{0} {0?laufender Prozess|laufende Prozesse} geprüft: Codesignatur, welcher Prozess jeden gestartet hat, der Code, den {1} davon ausführten, und {2} {2?geladene Bibliothek|geladene Bibliotheken}. {3} {3?Hinweis|Hinweise} auf Code, der weder von Apple noch von einer installierten App stammt.",
        "{0} {0?processo in esecuzione controllato|processi in esecuzione controllati}: firma del codice, quale processo ha avviato ciascuno, il codice che {1} di essi eseguivano e {2} {2?libreria caricata|librerie caricate}. {3} {3?indizio|indizi} di codice che non è né di Apple né di un’app installata.",
        "{0} {0?processo em execução verificado|processos em execução verificados}: assinatura de código, que processo iniciou cada um, o código que {1} deles executavam e {2} {2?biblioteca carregada|bibliotecas carregadas}. {3} {3?indício|indícios} de código que não é da Apple nem de uma app instalada.",
      ),
    ],
  ],
  ios_system_volume: [
    [
      /^The system volume was sealed and read-only/,
      t(
        "El volumen del sistema estaba sellado y en solo lectura, como en todo iPhone sin modificar.",
        "The system volume was sealed and read-only, as on every unmodified iPhone.",
        "Le volume système était scellé et en lecture seule, comme sur tout iPhone non modifié.",
        "Das Systemvolume war versiegelt und schreibgeschützt, wie auf jedem unveränderten iPhone.",
        "Il volume di sistema era sigillato e in sola lettura, come su ogni iPhone non modificato.",
        "O volume do sistema estava selado e só de leitura, como em qualquer iPhone não modificado.",
      ),
    ],
    [
      /^The system volume was modified/,
      t(
        "El volumen del sistema estaba modificado: no estaba sellado y en solo lectura.",
        "The system volume was modified: it was not sealed and read-only.",
        "Le volume système était modifié : il n’était pas scellé et en lecture seule.",
        "Das Systemvolume war verändert: Es war nicht versiegelt und schreibgeschützt.",
        "Il volume di sistema era modificato: non era sigillato e in sola lettura.",
        "O volume do sistema estava modificado: não estava selado e só de leitura.",
      ),
    ],
  ],
  android_running_processes: [
    [
      /^(\d+) running processes checked for root inside an app's sandbox, programs run from writable storage and superuser services; (\d+) apps installed outside the system checked for the identity of Android's own system\. (\d+) sign\(s\) of a compromised system\./,
      t(
        "{0} {0?proceso en ejecución revisado|procesos en ejecución revisados} por si había root dentro del aislamiento de una app, programas ejecutados desde almacenamiento escribible o servicios de superusuario; {1} {1?app instalada|apps instaladas} fuera del sistema {1?revisada|revisadas} por si {1?tenía|tenían} la identidad del propio Android. {2} {2?indicio|indicios} de un sistema comprometido.",
        "{0} running {0?process|processes} checked for root inside an app’s sandbox, programs run from writable storage and superuser services; {1} {1?app|apps} installed outside the system checked for the identity of Android’s own system. {2} {2?sign|signs} of a compromised system.",
        "{0} processus en cours {0?vérifié|vérifiés} : root dans le bac à sable d’une application, programmes lancés depuis un stockage inscriptible et services superutilisateur ; {1} {1?application installée|applications installées} hors du système {1?vérifiée|vérifiées} pour l’identité d’Android lui-même. {2} {2?indice|indices} d’un système compromis.",
        "{0} {0?laufender Prozess|laufende Prozesse} auf Root in der Sandbox einer App, Programme aus beschreibbarem Speicher und Superuser-Dienste geprüft; {1} außerhalb des Systems {1?installierte App|installierte Apps} auf die Identität von Android selbst geprüft. {2} {2?Hinweis|Hinweise} auf ein kompromittiertes System.",
        "{0} {0?processo in esecuzione controllato|processi in esecuzione controllati} per root nella sandbox di un’app, programmi eseguiti da memoria scrivibile e servizi di superutente; {1} {1?app installata|app installate} fuori dal sistema {1?controllata|controllate} per l’identità di Android stesso. {2} {2?indizio|indizi} di un sistema compromesso.",
        "{0} {0?processo em execução verificado|processos em execução verificados} quanto a root dentro do isolamento de uma app, programas executados a partir de armazenamento gravável e serviços de superutilizador; {1} {1?app instalada|apps instaladas} fora do sistema {1?verificada|verificadas} quanto à identidade do próprio Android. {2} {2?indício|indícios} de um sistema comprometido.",
      ),
    ],
    [
      /^The phone did not list its running processes/,
      t(
        "El móvil no mostró sus procesos en ejecución, así que no se revisaron.",
        "The phone did not list its running processes, so they were not checked.",
        "Le téléphone n’a pas listé ses processus en cours, ils n’ont donc pas été vérifiés.",
        "Das Gerät hat seine laufenden Prozesse nicht aufgelistet, daher wurden sie nicht geprüft.",
        "Il telefono non ha elencato i processi in esecuzione, quindi non sono stati controllati.",
        "O telemóvel não listou os processos em execução, por isso não foram verificados.",
      ),
    ],
  ],
  ios_unified_log: [
    [
      /^(\d+) programs that wrote (\d+) entries to the system log \((\d+) files; read in part, within the analysis limits\)/,
      t(
        "{0} {0?programa que escribió|programas que escribieron} {1} {1?entrada|entradas} en el registro del sistema ({2} {2?archivo|archivos}; leído en parte, dentro de los límites del análisis), {0?comparado|comparados} con los indicadores de procesos y rutas y {0?revisado|revisados} por si se ejecutaban desde carpetas inusuales. Solo se leyó qué programas se ejecutaron y cuándo, nunca los mensajes.",
        "{0} {0?program|programs} that wrote {1} {1?entry|entries} to the system log ({2} {2?file|files}; read in part, within the analysis limits) checked against signed process and path indicators and for executables running from unusual folders. Only which programs ran and when was read, never the messages.",
        "{0} {0?programme|programmes} ayant écrit {1} {1?entrée|entrées} dans le journal du système ({2} {2?fichier|fichiers} ; lu en partie, dans les limites de l’analyse), {0?comparé|comparés} aux indicateurs de processus et de chemins et {0?vérifié|vérifiés} pour des exécutables lancés depuis des dossiers inhabituels. Seuls les programmes exécutés et leurs dates ont été lus, jamais les messages.",
        "{0} {0?Programm, das|Programme, die} {1} {1?Eintrag|Einträge} ins Systemprotokoll {0?schrieb|schrieben} ({2} {2?Datei|Dateien}; teilweise gelesen, innerhalb der Analysegrenzen), mit Prozess- und Pfadindikatoren abgeglichen und auf Programme aus ungewöhnlichen Ordnern geprüft. Gelesen wurde nur, welche Programme wann liefen, nie die Meldungen.",
        "{0} {0?programma che ha scritto|programmi che hanno scritto} {1} {1?voce|voci} nel registro di sistema ({2} file; letto in parte, entro i limiti dell’analisi), {0?confrontato|confrontati} con gli indicatori di processi e percorsi e {0?controllato|controllati} per eseguibili avviati da cartelle insolite. È stato letto solo quali programmi sono stati eseguiti e quando, mai i messaggi.",
        "{0} {0?programa que escreveu|programas que escreveram} {1} {1?entrada|entradas} no registo do sistema ({2} {2?ficheiro|ficheiros}; lido em parte, dentro dos limites da análise), {0?comparado|comparados} com os indicadores de processos e caminhos e {0?verificado|verificados} quanto a executáveis lançados a partir de pastas invulgares. Só se leu que programas foram executados e quando, nunca as mensagens.",
      ),
    ],
    [
      /^(\d+) programs that wrote (\d+) entries to the system log \((\d+) files\)/,
      t(
        "{0} {0?programa que escribió|programas que escribieron} {1} {1?entrada|entradas} en el registro del sistema ({2} {2?archivo|archivos}), {0?comparado|comparados} con los indicadores de procesos y rutas y {0?revisado|revisados} por si se ejecutaban desde carpetas inusuales. Solo se leyó qué programas se ejecutaron y cuándo, nunca los mensajes.",
        "{0} {0?program|programs} that wrote {1} {1?entry|entries} to the system log ({2} {2?file|files}) checked against signed process and path indicators and for executables running from unusual folders. Only which programs ran and when was read, never the messages.",
        "{0} {0?programme|programmes} ayant écrit {1} {1?entrée|entrées} dans le journal du système ({2} {2?fichier|fichiers}), {0?comparé|comparés} aux indicateurs de processus et de chemins et {0?vérifié|vérifiés} pour des exécutables lancés depuis des dossiers inhabituels. Seuls les programmes exécutés et leurs dates ont été lus, jamais les messages.",
        "{0} {0?Programm, das|Programme, die} {1} {1?Eintrag|Einträge} ins Systemprotokoll {0?schrieb|schrieben} ({2} {2?Datei|Dateien}), mit Prozess- und Pfadindikatoren abgeglichen und auf Programme aus ungewöhnlichen Ordnern geprüft. Gelesen wurde nur, welche Programme wann liefen, nie die Meldungen.",
        "{0} {0?programma che ha scritto|programmi che hanno scritto} {1} {1?voce|voci} nel registro di sistema ({2} file), {0?confrontato|confrontati} con gli indicatori di processi e percorsi e {0?controllato|controllati} per eseguibili avviati da cartelle insolite. È stato letto solo quali programmi sono stati eseguiti e quando, mai i messaggi.",
        "{0} {0?programa que escreveu|programas que escreveram} {1} {1?entrada|entradas} no registo do sistema ({2} {2?ficheiro|ficheiros}), {0?comparado|comparados} com os indicadores de processos e caminhos e {0?verificado|verificados} quanto a executáveis lançados a partir de pastas invulgares. Só se leu que programas foram executados e quando, nunca as mensagens.",
      ),
    ],
  ],
  ios_security_update: [
    [
      /^iOS (\S+) is installed, older than every security release Apple lists \(checked (\S+)\)\.$/,
      t(
        "Está instalado iOS {0}, más antiguo que todas las versiones de seguridad que publica Apple (comprobado el {1}).",
        "iOS {0} is installed, older than every security release Apple lists (checked {1}).",
        "iOS {0} est installé, plus ancien que toutes les versions de sécurité publiées par Apple (vérifié le {1}).",
        "iOS {0} ist installiert, älter als alle Sicherheitsversionen, die Apple veröffentlicht (geprüft am {1}).",
        "È installato iOS {0}, più vecchio di tutte le versioni di sicurezza pubblicate da Apple (verificato il {1}).",
        "Está instalado o iOS {0}, mais antigo do que todas as versões de segurança publicadas pela Apple (verificado a {1}).",
      ),
    ],
    [
      /^iOS (\S+) is installed: Apple's latest security release for this iOS version is iOS (\S+) \((\S+); checked (\S+)\)\.$/,
      t(
        "Está instalado iOS {0}: la última versión de seguridad de Apple para esta versión de iOS es iOS {1} ({2}; comprobado el {3}).",
        "iOS {0} is installed: Apple's latest security release for this iOS version is iOS {1} ({2}; checked {3}).",
        "iOS {0} est installé : la dernière version de sécurité d’Apple pour cette version d’iOS est iOS {1} ({2} ; vérifié le {3}).",
        "iOS {0} ist installiert: Apples neueste Sicherheitsversion für diese iOS-Version ist iOS {1} ({2}; geprüft am {3}).",
        "È installato iOS {0}: l’ultima versione di sicurezza di Apple per questa versione di iOS è iOS {1} ({2}; verificato il {3}).",
        "Está instalado o iOS {0}: a última versão de segurança da Apple para esta versão do iOS é o iOS {1} ({2}; verificado a {3}).",
      ),
    ],
    [
      /^iOS (\S+) is installed\. Apple has published newer security updates: the latest for this iOS version is iOS (\S+) \((\S+)\)\. Since iOS \S+ came out, CISA has listed (\d+) vulnerabilities of Apple's iPhone software that attackers exploit\. Checked (\S+)\.$/,
      t(
        "Está instalado iOS {0}. Apple ha publicado actualizaciones de seguridad más recientes: la última para esta versión de iOS es iOS {1} ({2}). Desde que salió iOS {0}, CISA ha registrado {3} {3?vulnerabilidad|vulnerabilidades} del software del iPhone que los atacantes explotan. Comprobado el {4}.",
        "iOS {0} is installed. Apple has published newer security updates: the latest for this iOS version is iOS {1} ({2}). Since iOS {0} came out, CISA has listed {3} {3?vulnerability|vulnerabilities} of Apple's iPhone software that attackers exploit. Checked {4}.",
        "iOS {0} est installé. Apple a publié des mises à jour de sécurité plus récentes : la dernière pour cette version d’iOS est iOS {1} ({2}). Depuis la sortie d’iOS {0}, la CISA a répertorié {3} {3?vulnérabilité|vulnérabilités} du logiciel de l’iPhone {3?exploitée|exploitées} par des attaquants. Vérifié le {4}.",
        "iOS {0} ist installiert. Apple hat neuere Sicherheitsupdates veröffentlicht: das neueste für diese iOS-Version ist iOS {1} ({2}). Seit iOS {0} erschienen ist, hat die CISA {3} von Angreifern {3?ausgenutzte Schwachstelle|ausgenutzte Schwachstellen} der iPhone-Software erfasst. Geprüft am {4}.",
        "È installato iOS {0}. Apple ha pubblicato aggiornamenti di sicurezza più recenti: l’ultimo per questa versione di iOS è iOS {1} ({2}). Da quando è uscito iOS {0}, la CISA ha registrato {3} vulnerabilità del software dell’iPhone {3?sfruttata|sfruttate} da attaccanti. Verificato il {4}.",
        "Está instalado o iOS {0}. A Apple publicou atualizações de segurança mais recentes: a última para esta versão do iOS é o iOS {1} ({2}). Desde que saiu o iOS {0}, a CISA registou {3} {3?vulnerabilidade|vulnerabilidades} do software do iPhone {3?explorada|exploradas} por atacantes. Verificado a {4}.",
      ),
    ],
    [
      /^iOS (\S+) is installed\. Apple has published newer security updates: the latest for this iOS version is iOS (\S+) \((\S+)\)\. Checked (\S+)\.$/,
      t(
        "Está instalado iOS {0}. Apple ha publicado actualizaciones de seguridad más recientes: la última para esta versión de iOS es iOS {1} ({2}). Comprobado el {3}.",
        "iOS {0} is installed. Apple has published newer security updates: the latest for this iOS version is iOS {1} ({2}). Checked {3}.",
        "iOS {0} est installé. Apple a publié des mises à jour de sécurité plus récentes : la dernière pour cette version d’iOS est iOS {1} ({2}). Vérifié le {3}.",
        "iOS {0} ist installiert. Apple hat neuere Sicherheitsupdates veröffentlicht: das neueste für diese iOS-Version ist iOS {1} ({2}). Geprüft am {3}.",
        "È installato iOS {0}. Apple ha pubblicato aggiornamenti di sicurezza più recenti: l’ultimo per questa versione di iOS è iOS {1} ({2}). Verificato il {3}.",
        "Está instalado o iOS {0}. A Apple publicou atualizações de segurança mais recentes: a última para esta versão do iOS é o iOS {1} ({2}). Verificado a {3}.",
      ),
    ],
  ],
  android_security_update: [
    [
      /^Security patch (\S+): up to date or within (\d+) days of Google's latest bulletin \((\S+); checked (\S+)\)\.$/,
      t(
        "Parche de seguridad {0}: al día o con menos de {1} días de retraso respecto al último boletín de Google ({2}; comprobado el {3}).",
        "Security patch {0}: up to date or within {1} days of Google's latest bulletin ({2}; checked {3}).",
        "Correctif de sécurité {0} : à jour ou à moins de {1} jours du dernier bulletin de Google ({2} ; vérifié le {3}).",
        "Sicherheitspatch {0}: aktuell oder weniger als {1} Tage hinter Googles neuestem Bulletin ({2}; geprüft am {3}).",
        "Patch di sicurezza {0}: aggiornato o con meno di {1} giorni di ritardo rispetto all’ultimo bollettino di Google ({2}; verificato il {3}).",
        "Patch de segurança {0}: atualizado ou com menos de {1} dias de atraso face ao último boletim da Google ({2}; verificado a {3}).",
      ),
    ],
    [
      /^Security patch (\S+), (\d+) days older than Google's latest bulletin \((\S+)\)\. Since then CISA has listed (\d+) vulnerabilities of Android phones that attackers exploit\. Checked (\S+)\.$/,
      t(
        "Parche de seguridad {0}, {1} días más antiguo que el último boletín de Google ({2}). Desde entonces CISA ha registrado {3} {3?vulnerabilidad|vulnerabilidades} de móviles Android que los atacantes explotan. Comprobado el {4}.",
        "Security patch {0}, {1} days older than Google's latest bulletin ({2}). Since then CISA has listed {3} {3?vulnerability|vulnerabilities} of Android phones that attackers exploit. Checked {4}.",
        "Correctif de sécurité {0}, {1} jours plus ancien que le dernier bulletin de Google ({2}). Depuis, la CISA a répertorié {3} {3?vulnérabilité|vulnérabilités} de téléphones Android {3?exploitée|exploitées} par des attaquants. Vérifié le {4}.",
        "Sicherheitspatch {0}, {1} Tage älter als Googles neuestes Bulletin ({2}). Seitdem hat die CISA {3} von Angreifern {3?ausgenutzte Schwachstelle|ausgenutzte Schwachstellen} von Android-Telefonen erfasst. Geprüft am {4}.",
        "Patch di sicurezza {0}, {1} giorni più vecchio dell’ultimo bollettino di Google ({2}). Da allora la CISA ha registrato {3} vulnerabilità dei telefoni Android {3?sfruttata|sfruttate} da attaccanti. Verificato il {4}.",
        "Patch de segurança {0}, {1} dias mais antigo do que o último boletim da Google ({2}). Desde então a CISA registou {3} {3?vulnerabilidade|vulnerabilidades} de telemóveis Android {3?explorada|exploradas} por atacantes. Verificado a {4}.",
      ),
    ],
    [
      /^Security patch (\S+), (\d+) days older than Google's latest bulletin \((\S+)\)\. Checked (\S+)\.$/,
      t(
        "Parche de seguridad {0}, {1} días más antiguo que el último boletín de Google ({2}). Comprobado el {3}.",
        "Security patch {0}, {1} days older than Google's latest bulletin ({2}). Checked {3}.",
        "Correctif de sécurité {0}, {1} jours plus ancien que le dernier bulletin de Google ({2}). Vérifié le {3}.",
        "Sicherheitspatch {0}, {1} Tage älter als Googles neuestes Bulletin ({2}). Geprüft am {3}.",
        "Patch di sicurezza {0}, {1} giorni più vecchio dell’ultimo bollettino di Google ({2}). Verificato il {3}.",
        "Patch de segurança {0}, {1} dias mais antigo do que o último boletim da Google ({2}). Verificado a {3}.",
      ),
    ],
  ],
  network_observation: [
    [
      /^Observed for (\d+) seconds without a single packet/,
      t(
        "Red observada durante {0} s sin un solo paquete: probablemente el móvil no estaba conectado a wifi ni a datos móviles.",
        "Network observed for {0} s without a single packet: the phone was probably not connected to Wi-Fi or mobile data.",
        "Réseau observé pendant {0} s sans un seul paquet : le téléphone n’était probablement connecté ni au Wi-Fi ni aux données mobiles.",
        "Netzwerk {0} s beobachtet, ohne ein einziges Paket: das Gerät war wahrscheinlich weder mit WLAN noch mit mobilen Daten verbunden.",
        "Rete osservata per {0} s senza un solo pacchetto: probabilmente il telefono non era collegato al Wi-Fi né ai dati mobili.",
        "Rede observada durante {0} s sem um único pacote: provavelmente o telemóvel não estava ligado ao Wi-Fi nem aos dados móveis.",
      ),
    ],
    [
      /^Observed for (\d+) seconds \(at least 120, longer while the copy ran\)/,
      t(
        "Red observada durante {0} s (al menos 120, y más mientras duró la copia). Una amenaza que permanezca inactiva en ese tiempo puede no aparecer.",
        "Network observed for {0} s (at least 120, longer while the copy ran). A threat that stays quiet meanwhile may not show up.",
        "Réseau observé pendant {0} s (au moins 120, plus tant que la copie durait). Une menace restée inactive pendant ce temps peut ne pas apparaître.",
        "Netzwerk {0} s beobachtet (mindestens 120, länger während der Kopie). Eine in dieser Zeit inaktive Bedrohung wird möglicherweise nicht sichtbar.",
        "Rete osservata per {0} s (almeno 120, di più mentre durava la copia). Una minaccia inattiva in quel tempo potrebbe non comparire.",
        "Rede observada durante {0} s (pelo menos 120, mais enquanto durou a cópia). Uma ameaça inativa nesse tempo pode não aparecer.",
      ),
    ],
    [
      /^Observed for (\d+) of at least 120 seconds: the phone ended the capture and it could not be resumed/,
      t(
        "Red observada solo {0} de al menos 120 s: el móvil cerró la captura y no se pudo reanudar.",
        "Network observed for only {0} of at least 120 s: the phone ended the capture and it could not be resumed.",
        "Réseau observé seulement {0} s sur au moins 120 : le téléphone a arrêté la capture et elle n’a pas pu reprendre.",
        "Netzwerk nur {0} von mindestens 120 s beobachtet: das Gerät hat die Aufzeichnung beendet und sie ließ sich nicht fortsetzen.",
        "Rete osservata solo {0} s su almeno 120: il telefono ha chiuso la cattura e non è stato possibile riprenderla.",
        "Rede observada apenas {0} de pelo menos 120 s: o telemóvel terminou a captura e não foi possível retomá-la.",
      ),
    ],
    [
      /^Observed for (\d+) of at least 120 seconds: the capture could not start/,
      t(
        "Red observada solo {0} de al menos 120 s: la captura no pudo empezar.",
        "Network observed for only {0} of at least 120 s: the capture could not start.",
        "Réseau observé seulement {0} s sur au moins 120 : la capture n’a pas pu démarrer.",
        "Netzwerk nur {0} von mindestens 120 s beobachtet: die Aufzeichnung konnte nicht starten.",
        "Rete osservata solo {0} s su almeno 120: la cattura non è potuta partire.",
        "Rede observada apenas {0} de pelo menos 120 s: a captura não conseguiu começar.",
      ),
    ],
    [
      /^Observed for (\d+) of at least 120 seconds: the capture was interrupted/,
      t(
        "Red observada solo {0} de al menos 120 s: la captura se interrumpió.",
        "Network observed for only {0} of at least 120 s: the capture was interrupted.",
        "Réseau observé seulement {0} s sur au moins 120 : la capture a été interrompue.",
        "Netzwerk nur {0} von mindestens 120 s beobachtet: die Aufzeichnung wurde unterbrochen.",
        "Rete osservata solo {0} s su almeno 120: la cattura è stata interrotta.",
        "Rede observada apenas {0} de pelo menos 120 s: a captura foi interrompida.",
      ),
    ],
    [
      /^Observed for (\d+) of at least 120 seconds: the capture reached its size limit/,
      t(
        "Red observada solo {0} de al menos 120 s: la captura llegó a su tamaño máximo.",
        "Network observed for only {0} of at least 120 s: the capture reached its size limit.",
        "Réseau observé seulement {0} s sur au moins 120 : la capture a atteint sa taille maximale.",
        "Netzwerk nur {0} von mindestens 120 s beobachtet: die Aufzeichnung hat ihre Größengrenze erreicht.",
        "Rete osservata solo {0} s su almeno 120: la cattura ha raggiunto la dimensione massima.",
        "Rede observada apenas {0} de pelo menos 120 s: a captura atingiu o tamanho máximo.",
      ),
    ],
    [
      /^Observed for (\d+) of at least 120 seconds: its length could not be verified/,
      t(
        "Red observada solo {0} de al menos 120 s: no se pudo verificar su duración.",
        "Network observed for only {0} of at least 120 s: its length could not be verified.",
        "Réseau observé seulement {0} s sur au moins 120 : sa durée n’a pas pu être vérifiée.",
        "Netzwerk nur {0} von mindestens 120 s beobachtet: ihre Dauer ließ sich nicht prüfen.",
        "Rete osservata solo {0} s su almeno 120: la sua durata non è verificabile.",
        "Rede observada apenas {0} de pelo menos 120 s: a sua duração não pôde ser verificada.",
      ),
    ],
  ],
  network_names: [
    [
      /^(\d+) destination names read \((\d+) DNS lookups, (\d+) TLS server names, (\d+) HTTP hosts\)/,
      t(
        "{0} {0?destino leído|destinos leídos} ({1} {1?consulta|consultas} DNS, {2} {2?nombre|nombres} de servidor de conexiones cifradas y {3} {3?host|hosts} HTTP) y {0?comparado|comparados} con dominios de spyware conocidos.",
        "{0} destination {0?name|names} read ({1} DNS {1?lookup|lookups}, {2} server {2?name|names} of encrypted connections, {3} HTTP {3?host|hosts}) and compared with known spyware domains.",
        "{0} {0?nom|noms} de destination {0?lu|lus} ({1} {1?requête|requêtes} DNS, {2} {2?nom|noms} de serveur de connexions chiffrées, {3} {3?hôte|hôtes} HTTP) et {0?comparé|comparés} aux domaines de logiciels espions connus.",
        "{0} {0?Zielname|Zielnamen} gelesen ({1} {1?DNS-Anfrage|DNS-Anfragen}, {2} {2?Servername|Servernamen} verschlüsselter Verbindungen, {3} {3?HTTP-Host|HTTP-Hosts}) und mit bekannten Spyware-Domains abgeglichen.",
        "{0} {0?nome|nomi} di destinazione {0?letto|letti} ({1} {1?richiesta|richieste} DNS, {2} {2?nome|nomi} di server di connessioni cifrate, {3} host HTTP) e {0?confrontato|confrontati} con domini di spyware noti.",
        "{0} {0?nome|nomes} de destino {0?lido|lidos} ({1} {1?consulta|consultas} DNS, {2} {2?nome|nomes} de servidor de ligações encriptadas, {3} {3?anfitrião|anfitriões} HTTP) e {0?comparado|comparados} com domínios de spyware conhecidos.",
      ),
    ],
  ],
  network_encrypted_dns: [
    [
      /^No unencrypted DNS lookups were seen across (\d+) encrypted connections; iCloud Private Relay is on/,
      t(
        "No se vieron consultas DNS sin cifrar en {0} {0?conexión cifrada|conexiones cifradas}: iCloud Private Relay está activado. Los destinos se leyeron de los nombres de servidor de las conexiones cifradas y de sus direcciones.",
        "No unencrypted DNS lookups were seen across {0} encrypted {0?connection|connections}: iCloud Private Relay is on. Destinations were read from the server names of encrypted connections and their addresses.",
        "Aucune requête DNS non chiffrée sur {0} {0?connexion chiffrée|connexions chiffrées} : iCloud Private Relay est activé. Les destinations ont été lues dans les noms de serveur des connexions chiffrées et leurs adresses.",
        "Keine unverschlüsselten DNS-Anfragen in {0} {0?verschlüsselten Verbindung|verschlüsselten Verbindungen}: iCloud Privat-Relay ist aktiv. Die Ziele wurden aus den Servernamen verschlüsselter Verbindungen und ihren Adressen gelesen.",
        "Nessuna richiesta DNS non cifrata su {0} {0?connessione cifrata|connessioni cifrate}: iCloud Private Relay è attivo. Le destinazioni sono state lette dai nomi di server delle connessioni cifrate e dai loro indirizzi.",
        "Nenhuma consulta DNS não encriptada em {0} {0?ligação encriptada|ligações encriptadas}: o iCloud Private Relay está ativo. Os destinos foram lidos dos nomes de servidor das ligações encriptadas e dos seus endereços.",
      ),
    ],
    [
      /^No unencrypted DNS lookups were seen across (\d+) encrypted connections/,
      t(
        "No se vieron consultas DNS sin cifrar en {0} {0?conexión cifrada|conexiones cifradas}: el móvil usa DNS cifrado o iCloud Private Relay. Los destinos se leyeron de los nombres de servidor de las conexiones cifradas y de sus direcciones.",
        "No unencrypted DNS lookups were seen across {0} encrypted {0?connection|connections}: the phone uses encrypted DNS or iCloud Private Relay. Destinations were read from the server names of encrypted connections and their addresses.",
        "Aucune requête DNS non chiffrée sur {0} {0?connexion chiffrée|connexions chiffrées} : le téléphone utilise un DNS chiffré ou iCloud Private Relay. Les destinations ont été lues dans les noms de serveur des connexions chiffrées et leurs adresses.",
        "Keine unverschlüsselten DNS-Anfragen in {0} {0?verschlüsselten Verbindung|verschlüsselten Verbindungen}: Das Gerät nutzt verschlüsseltes DNS oder iCloud Privat-Relay. Die Ziele wurden aus den Servernamen verschlüsselter Verbindungen und ihren Adressen gelesen.",
        "Nessuna richiesta DNS non cifrata su {0} {0?connessione cifrata|connessioni cifrate}: il telefono usa DNS cifrato o iCloud Private Relay. Le destinazioni sono state lette dai nomi di server delle connessioni cifrate e dai loro indirizzi.",
        "Nenhuma consulta DNS não encriptada em {0} {0?ligação encriptada|ligações encriptadas}: o telemóvel usa DNS encriptado ou o iCloud Private Relay. Os destinos foram lidos dos nomes de servidor das ligações encriptadas e dos seus endereços.",
      ),
    ],
  ],
  network_periodic_connections: [
    [
      /^(\d+) destination\(s\) contacted repeatedly at a steady pace/,
      t(
        "{0} {0?destino contactado|destinos contactados} una y otra vez a un ritmo constante.",
        "{0} {0?destination|destinations} contacted again and again at a steady pace.",
        "{0} {0?destination contactée|destinations contactées} à plusieurs reprises à un rythme régulier.",
        "{0} {0?Ziel|Ziele} wiederholt in festem Takt kontaktiert.",
        "{0} {0?destinazione contattata|destinazioni contattate} più volte a ritmo costante.",
        "{0} {0?destino contactado|destinos contactados} repetidamente a um ritmo constante.",
      ),
    ],
  ],
  android_background_upload: [
    [
      /^Background data per app was not reviewed/,
      t(
        "No se revisaron los datos enviados en segundo plano: no se pidió.",
        "Data sent in the background was not reviewed: it was not asked for.",
        "Les données envoyées en arrière-plan n’ont pas été vérifiées : ce n’était pas demandé.",
        "Im Hintergrund gesendete Daten wurden nicht geprüft: Das war nicht gewünscht.",
        "I dati inviati in background non sono stati controllati: non era richiesto.",
        "Os dados enviados em segundo plano não foram verificados: não foi pedido.",
      ),
    ],
    [
      /^(\d+) apps sent data in the background; (\d+) worth reviewing/,
      t(
        "{0} {0?app envió|apps enviaron} datos en segundo plano; {1} {1?merece|merecen} revisión ({1?instalada|instaladas} fuera de las tiendas o con comportamiento de spyware).",
        "{0} {0?app|apps} sent data in the background; {1} {1?is|are} worth reviewing (installed outside the stores or acting like spyware).",
        "{0} {0?application a envoyé|applications ont envoyé} des données en arrière-plan ; {1} à vérifier ({1?installée|installées} hors des boutiques ou agissant comme un logiciel espion).",
        "{0} {0?App hat|Apps haben} im Hintergrund Daten gesendet; {1} {1?ist|sind} zu prüfen (außerhalb der Stores installiert oder mit Spyware-Verhalten).",
        "{0} app {0?ha|hanno} inviato dati in background; {1} da verificare ({1?installata|installate} fuori dagli store o con comportamento da spyware).",
        "{0} {0?app enviou|apps enviaram} dados em segundo plano; {1} {1?merece|merecem} revisão ({1?instalada|instaladas} fora das lojas ou com comportamento de spyware).",
      ),
    ],
  ],
  android_behavior: [
    [
      /^(\d+) apps not pre-installed were checked for spyware behaviour.*?(\d+) matched the spyware profile and (\d+) are listed for review/s, // NOSONAR: short text written by the app
      t(
        "{0} {0?app no preinstalada revisada|apps no preinstaladas revisadas} en busca de comportamiento de spyware: iconos ocultos, nombres que imitan al sistema, accesos especiales y permisos sensibles. {1} {1?coincide|coinciden} con el perfil de spyware y {2} {2?queda como punto|quedan como puntos} a revisar. No se ven las apps ocultas por un root o un sistema modificado.",
        "{0} {0?app|apps} not pre-installed checked for spyware behaviour: hidden icons, names imitating the system, special access and sensitive permissions. {1} matched the spyware profile and {2} {2?is a point|are points} to review. Apps hidden by root or a modified system cannot be seen.",
        "{0} {0?application non préinstallée vérifiée|applications non préinstallées vérifiées} pour un comportement de logiciel espion : icônes cachées, noms imitant le système, accès spéciaux et autorisations sensibles. {1} {1?correspond|correspondent} au profil et {2} {2?est un point|sont des points} à vérifier. Les applications cachées par un root ou un système modifié restent invisibles.",
        "{0} nicht {0?vorinstallierte App|vorinstallierte Apps} auf Spyware-Verhalten geprüft: versteckte Symbole, systemähnliche Namen, Sonderzugriffe und sensible Berechtigungen. {1} {1?entspricht|entsprechen} dem Spyware-Profil, {2} {2?ist ein zu prüfender Punkt|sind zu prüfende Punkte}. Durch Root oder ein verändertes System versteckte Apps bleiben unsichtbar.",
        "{0} app non {0?preinstallata controllata|preinstallate controllate} per comportamenti da spyware: icone nascoste, nomi che imitano il sistema, accessi speciali e permessi sensibili. {1} {1?corrisponde|corrispondono} al profilo di spyware e {2} {2?è un punto|sono punti} da verificare. Le app nascoste da root o da un sistema modificato non sono visibili.",
        "{0} {0?app não pré-instalada verificada|apps não pré-instaladas verificadas} quanto a comportamento de spyware: ícones ocultos, nomes que imitam o sistema, acessos especiais e permissões sensíveis. {1} {1?corresponde|correspondem} ao perfil de spyware e {2} {2?é um ponto|são pontos} a rever. As apps escondidas por root ou um sistema modificado não são visíveis.",
      ),
    ],
  ],
  android_system_integrity: [
    [
      /No sign of a modified system was found/,
      t(
        "Revisados binarios de superusuario, modo de SELinux, firma del sistema, modo depurable y bloqueo del gestor de arranque. Sin señales de un sistema modificado.",
        "Checked superuser binaries, SELinux mode, system signature, debuggable flags and bootloader lock. No sign of a modified system.",
        "Binaires superutilisateur, mode SELinux, signature du système, mode débogable et verrouillage du chargeur d’amorçage vérifiés. Aucun signe de système modifié.",
        "Superuser-Binärdateien, SELinux-Modus, Systemsignatur, Debug-Status und Bootloader-Sperre geprüft. Kein Hinweis auf ein verändertes System.",
        "Controllati binari di superutente, modalità SELinux, firma del sistema, modalità di debug e blocco del bootloader. Nessun segno di sistema modificato.",
        "Verificados binários de superutilizador, modo SELinux, assinatura do sistema, modo depurável e bloqueio do bootloader. Sem sinais de sistema modificado.",
      ),
    ],
    [
      / (\d+) sign\(s\) of a modified system/,
      t(
        "Revisados binarios de superusuario, modo de SELinux, firma del sistema, modo depurable y bloqueo del gestor de arranque. Señales de un sistema modificado: {0}.",
        "Checked superuser binaries, SELinux mode, system signature, debuggable flags and bootloader lock. Signs of a modified system: {0}.",
        "Binaires superutilisateur, mode SELinux, signature du système, mode débogable et verrouillage du chargeur d’amorçage vérifiés. Signes de système modifié : {0}.",
        "Superuser-Binärdateien, SELinux-Modus, Systemsignatur, Debug-Status und Bootloader-Sperre geprüft. Hinweise auf ein verändertes System: {0}.",
        "Controllati binari di superutente, modalità SELinux, firma del sistema, modalità di debug e blocco del bootloader. Segni di sistema modificato: {0}.",
        "Verificados binários de superutilizador, modo SELinux, assinatura do sistema, modo depurável e bloqueio do bootloader. Sinais de sistema modificado: {0}.",
      ),
    ],
  ],
  enigm_link_and_profile_analysis: [
    [
      /(\d+) suspicious domain\(s\).*?; (\d+) profile\(s\) for review/s, // NOSONAR: short text written by the app
      t(
        "Enlaces de mensajes, historial y consultas DNS revisados en busca de dominios que suplantan marcas, letras parecidas, enlaces a direcciones IP, a DNS dinámico o a túneles, y perfiles capaces de interceptar el tráfico. Dominios sospechosos: {0}. Perfiles a revisar: {1}. Un enlace con aspecto legítimo también puede ser malicioso.",
        "Links in messages, browsing history and DNS lookups checked for domains impersonating brands, look-alike letters, bare IP links, links to dynamic DNS or tunnels, and profiles able to intercept traffic. Suspicious domains: {0}. Profiles to review: {1}. A link that looks legitimate can still be malicious.",
        "Liens des messages, historique et requêtes DNS vérifiés pour repérer les domaines usurpant des marques, les lettres trompeuses, les liens vers des adresses IP, des DNS dynamiques ou des tunnels, et les profils capables d’intercepter le trafic. Domaines suspects : {0}. Profils à vérifier : {1}. Un lien d’apparence légitime peut aussi être malveillant.",
        "Links in Nachrichten, Browserverlauf und DNS-Anfragen auf Domains geprüft, die Marken nachahmen, ähnliche Buchstaben, Links zu IP-Adressen, dynamischem DNS oder Tunneln sowie Profile, die Verkehr abfangen können. Verdächtige Domains: {0}. Zu prüfende Profile: {1}. Auch ein seriös wirkender Link kann schädlich sein.",
        "Link nei messaggi, cronologia e richieste DNS controllati per domini che imitano marchi, lettere simili, link a indirizzi IP, a DNS dinamici o a tunnel, e profili in grado di intercettare il traffico. Domini sospetti: {0}. Profili da verificare: {1}. Anche un link dall’aspetto legittimo può essere dannoso.",
        "Ligações em mensagens, histórico e consultas DNS verificadas quanto a domínios que imitam marcas, letras semelhantes, ligações para endereços IP, DNS dinâmico ou túneis, e perfis capazes de intercetar o tráfego. Domínios suspeitos: {0}. Perfis a rever: {1}. Uma ligação com aspeto legítimo também pode ser maliciosa.",
      ),
    ],
  ],
  ios_crash_reports: [
    [
      /^(\d+) crash report\(s\).*?read over USB.*?; (\d+) executable\(s\) ran from folders where code never runs/s, // NOSONAR: short text written by the app
      t(
        "{0} {0?informe de fallos leído|informes de fallos leídos} por USB. Los nombres y rutas de los procesos se compararon con los indicadores firmados y con ubicaciones inusuales: {1} {1?se ejecutó|se ejecutaron} desde carpetas donde nunca se ejecuta código. El iPhone guarda estos informes durante un tiempo limitado.",
        "{0} crash {0?report|reports} read over USB. Process names and paths were compared with the signed indicators and with unusual locations: {1} ran from folders where code never runs. The iPhone keeps these reports for a limited time.",
        "{0} {0?rapport de plantage lu|rapports de plantage lus} par USB. Les noms et chemins des processus ont été comparés aux indicateurs signés et aux emplacements inhabituels : {1} {1?s’est exécuté|se sont exécutés} depuis des dossiers où aucun code ne s’exécute. L’iPhone conserve ces rapports pendant une durée limitée.",
        "{0} {0?Absturzbericht|Absturzberichte} über USB gelesen. Prozessnamen und -pfade wurden mit den signierten Indikatoren und ungewöhnlichen Orten abgeglichen: {1} {1?lief|liefen} aus Ordnern, in denen nie Code läuft. Das iPhone bewahrt diese Berichte nur begrenzt auf.",
        "{0} {0?rapporto di arresto letto|rapporti di arresto letti} via USB. Nomi e percorsi dei processi sono stati confrontati con gli indicatori firmati e con posizioni insolite: {1} {1?è stato eseguito|sono stati eseguiti} da cartelle in cui il codice non viene mai eseguito. L’iPhone conserva questi rapporti per un tempo limitato.",
        "{0} {0?relatório de falhas lido|relatórios de falhas lidos} por USB. Os nomes e caminhos dos processos foram comparados com os indicadores assinados e com localizações invulgares: {1} {1?executou-se|executaram-se} a partir de pastas onde nunca se executa código. O iPhone guarda estes relatórios durante um tempo limitado.",
      ),
    ],
    [
      /^Crash reports could not be read over USB/,
      t(
        "No se pudieron leer los informes de fallos por USB.",
        "The crash reports could not be read over USB.",
        "Les rapports de plantage n’ont pas pu être lus par USB.",
        "Die Absturzberichte konnten nicht über USB gelesen werden.",
        "Non è stato possibile leggere i rapporti di arresto via USB.",
        "Não foi possível ler os relatórios de falhas por USB.",
      ),
    ],
  ],
  ios_shutdown_log: [
    [
      /^(\d+) reboot record\(s\).*?; (\d+) process\(es\) delayed a reboot/s, // NOSONAR: short text written by the app
      t(
        "{0} {0?reinicio registrado|reinicios registrados}; {1} {1?proceso retrasó|procesos retrasaron} un reinicio. {1?Se comparó|Cada uno se comparó} con los indicadores firmados y se buscaron ejecutables en carpetas inusuales, el método con el que Kaspersky encontró Pegasus.",
        "{0} {0?reboot|reboots} recorded; {1} {1?process|processes} delayed a reboot. {1?It was|Each was} compared with the signed indicators and checked for executables in unusual folders, the method Kaspersky used to find Pegasus.",
        "{0} {0?redémarrage enregistré|redémarrages enregistrés} ; {1} processus {1?a retardé|ont retardé} un redémarrage. {1?Il a été comparé|Chacun a été comparé} aux indicateurs signés et vérifié pour des exécutables dans des dossiers inhabituels, la méthode avec laquelle Kaspersky a trouvé Pegasus.",
        "{0} {0?Neustart|Neustarts} aufgezeichnet; {1} {1?Prozess verzögerte|Prozesse verzögerten} einen Neustart. {1?Er|Jeder} wurde mit den signierten Indikatoren abgeglichen und auf Programme in ungewöhnlichen Ordnern geprüft, die Methode, mit der Kaspersky Pegasus fand.",
        "{0} {0?riavvio registrato|riavvii registrati}; {1} {1?processo ha|processi hanno} ritardato un riavvio. {1?È stato|Ognuno è stato} confrontato con gli indicatori firmati e controllato per eseguibili in cartelle insolite, il metodo con cui Kaspersky ha trovato Pegasus.",
        "{0} {0?reinício registado|reinícios registados}; {1} {1?processo atrasou|processos atrasaram} um reinício. {1?Foi|Cada um foi} comparado com os indicadores assinados e verificado quanto a executáveis em pastas invulgares, o método com que a Kaspersky encontrou o Pegasus.",
      ),
    ],
    [
      /^The phone has no sysdiagnose/,
      t(
        "El iPhone no tiene un sysdiagnose, que guarda el registro de apagado. Para incluirlo, elige el análisis profundo antes de empezar.",
        "The iPhone has no sysdiagnose, which holds the shutdown log. To include it, choose the deep check before you start.",
        "L’iPhone n’a pas de sysdiagnose, qui contient le journal d’arrêt. Pour l’inclure, choisissez l’analyse approfondie avant de commencer.",
        "Das iPhone hat keine Sysdiagnose, die das Ausschaltprotokoll enthält. Um sie einzubeziehen, wählen Sie vor dem Start die Tiefenprüfung.",
        "L’iPhone non ha un sysdiagnose, che contiene il registro di spegnimento. Per includerlo, scegli l’analisi approfondita prima di iniziare.",
        "O iPhone não tem um sysdiagnose, que guarda o registo de encerramento. Para o incluir, escolha a análise profunda antes de começar.",
      ),
    ],
    [
      /^The sysdiagnose asked for in this scan was not found on the phone/,
      t(
        "El sysdiagnose pedido en este análisis no estaba en el iPhone al terminar. Vuelve a analizar con el análisis profundo para incluirlo.",
        "The sysdiagnose asked for in this scan was not on the iPhone at the end. Scan again with the deep check to include it.",
        "Le sysdiagnose demandé pendant cette analyse n’était pas sur l’iPhone à la fin. Relancez l’analyse avec l’analyse approfondie pour l’inclure.",
        "Die in dieser Analyse angeforderte Sysdiagnose war am Ende nicht auf dem iPhone. Analysieren Sie erneut mit der Tiefenprüfung, um sie einzubeziehen.",
        "Il sysdiagnose richiesto in questa analisi non era sull’iPhone alla fine. Ripeti l’analisi con l’analisi approfondita per includerlo.",
        "O sysdiagnose pedido nesta análise não estava no iPhone no fim. Repita a análise com a análise profunda para o incluir.",
      ),
    ],
    [
      /^A sysdiagnose was still being generated/,
      t(
        "El sysdiagnose aún se estaba generando al terminar. Vuelve a analizar en unos minutos para incluirlo.",
        "The sysdiagnose was still being generated when the scan ended. Scan again in a few minutes to include it.",
        "Le sysdiagnose était encore en cours de création à la fin. Relancez l’analyse dans quelques minutes pour l’inclure.",
        "Die Sysdiagnose wurde am Ende noch erstellt. Analysieren Sie in einigen Minuten erneut, um sie einzubeziehen.",
        "Il sysdiagnose era ancora in preparazione alla fine. Ripeti l’analisi tra qualche minuto per includerlo.",
        "O sysdiagnose ainda estava a ser gerado no fim. Volta a analisar dentro de alguns minutos para o incluir.",
      ),
    ],
    [
      /^The newest sysdiagnose is too large/,
      t(
        "El sysdiagnose más reciente no cabe en el espacio libre del disco; no se leyó su registro de apagado.",
        "The newest sysdiagnose does not fit in the free disk space; its shutdown log was not read.",
        "Le sysdiagnose le plus récent ne tient pas dans l’espace disque libre ; son journal d’arrêt n’a pas été lu.",
        "Die neueste Sysdiagnose passt nicht in den freien Speicher; ihr Ausschaltprotokoll wurde nicht gelesen.",
        "Il sysdiagnose più recente non entra nello spazio libero su disco; il suo registro di spegnimento non è stato letto.",
        "O sysdiagnose mais recente não cabe no espaço livre do disco; o registo de encerramento não foi lido.",
      ),
    ],
    [
      /^The newest sysdiagnose has no shutdown log/,
      t(
        "El sysdiagnose más reciente no incluye registro de apagado.",
        "The newest sysdiagnose has no shutdown log.",
        "Le sysdiagnose le plus récent ne contient pas de journal d’arrêt.",
        "Die neueste Sysdiagnose enthält kein Ausschaltprotokoll.",
        "Il sysdiagnose più recente non contiene il registro di spegnimento.",
        "O sysdiagnose mais recente não inclui registo de encerramento.",
      ),
    ],
    [
      /^The sysdiagnose could not be read over USB/,
      t(
        "No se pudo leer el sysdiagnose por USB; no se analizó el registro de apagado.",
        "The sysdiagnose could not be read over USB; the shutdown log was not analysed.",
        "Le sysdiagnose n’a pas pu être lu par USB ; le journal d’arrêt n’a pas été analysé.",
        "Die Sysdiagnose konnte nicht über USB gelesen werden; das Ausschaltprotokoll wurde nicht analysiert.",
        "Non è stato possibile leggere il sysdiagnose via USB; il registro di spegnimento non è stato analizzato.",
        "Não foi possível ler o sysdiagnose por USB; o registo de encerramento não foi analisado.",
      ),
    ],
  ],
  network_lookalike_domains: [
    [
      /^(\d+) looked-up domain\(s\) imitate a trusted brand(?: \(first (\d+) listed\))?\.$/,
      t(
        "Dominios consultados que imitan una marca de confianza: {0}.",
        "Looked-up domains imitating a trusted brand: {0}.",
        "Domaines consultés imitant une marque de confiance : {0}.",
        "Abgefragte Domains, die eine vertrauenswürdige Marke imitieren: {0}.",
        "Domini consultati che imitano un marchio affidabile: {0}.",
        "Domínios consultados que imitam uma marca de confiança: {0}.",
      ),
    ],
  ],
  network_findings_limit: [
    [
      /./,
      t(
        "Se alcanzó el límite de indicios; el informe está incompleto.",
        "Finding limit reached; the report is incomplete.",
        "Limite de signaux atteinte ; le rapport est incomplet.",
        "Hinweislimit erreicht; der Bericht ist unvollständig.",
        "Raggiunto il limite di indizi; il rapporto è incompleto.",
        "Limite de indícios atingido; o relatório está incompleto.",
      ),
    ],
  ],
  ios_diagnostics_finding_limit: [
    [
      /./,
      t(
        "Se alcanzó el límite de indicios; las trazas de procesos están incompletas.",
        "Finding limit reached; process traces are incomplete.",
        "Limite de signaux atteinte ; les traces de processus sont incomplètes.",
        "Hinweislimit erreicht; die Prozessspuren sind unvollständig.",
        "Raggiunto il limite di indizi; le tracce dei processi sono incomplete.",
        "Limite de indícios atingido; os vestígios de processos estão incompletos.",
      ),
    ],
  ],
};
export const extraLanguages = LANGS;
