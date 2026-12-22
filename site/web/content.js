// The landing page text that is also data: the headline, the indicator counts
// by family, the checks and the questions. Written in Spanish; the other
// languages translate it with their dictionary (i18n.js).
window.SCAN = {
 "hero": {
  "title": "Tu móvil sabe dónde estás, con quién hablas y qué escribes.",
  "tone": "¡Comprobamos que nadie más lo sepa!",
  "cta": "Analizar mi móvil",
  "note": "Gratis, sin cuenta, sin excusas"
 },
 "familiesTitle": "Lo que buscamos",
 "total": 12478,
 "families": [
  [
   "Stalkerware",
   5762
  ],
  [
   "Pegasus",
   1566
  ],
  [
   "Predator",
   584
  ],
  [
   "Donot Team",
   257
  ],
  [
   "BadBazaar",
   221
  ],
  [
   "Coruna",
   214
  ]
 ],
 "checkTitle": "Qué revisamos",
 "checks": [
  "Mensajes, iMessage y adjuntos, y los enlaces que contienen.",
  "Historial y datos de navegación.",
  "Apps y quién las firmó, procesos y los permisos que usan.",
  "Perfiles de configuración, certificados, integridad del sistema y actualizaciones de seguridad.",
  "Dominios y conexiones, también por DNS privado o proxy.",
  "Registros del iPhone: fallos de apps, apagados, procesos en marcha, el código que ejecutan y registro del sistema."
 ],
 "compatTitle": "Compatibilidad",
 "faqTitle": "Preguntas frecuentes",
 "faqSub": "Todo lo que necesitas saber antes, durante y después del análisis.",
 "faq": [
  [
   "¿Enigm Scan es gratis de verdad o tiene algún coste oculto?",
   "Es gratis de verdad. No te pedimos cuenta, correo electrónico ni tarjeta, y no hay funciones de pago escondidas ni límite de análisis: puedes revisar tus móviles tantas veces como quieras. Enigm Scan es un proyecto de código abierto de Enigm, la empresa suiza de privacidad que también desarrolla mensajería y llamadas privadas. Lo ofrecemos gratis porque comprobar si te espían no debería depender de lo que puedas pagar."
  ],
  [
   "¿Qué necesito para poder analizar mi móvil?",
   "Un ordenador: un Mac con macOS 13 o posterior, o un PC con Windows o Linux. También tu móvil, iPhone o Android, y un cable USB que transmita datos; algunos cables baratos solo sirven para cargar y el ordenador no verá el móvil con ellos. Si analizas un iPhone desde Windows, instala antes la app Apple Devices de Microsoft Store; en Linux necesitas usbmuxd, que la mayoría de distribuciones ya incluyen. No hace falta instalar nada más: Enigm Scan se abre directamente desde el archivo descargado."
  ],
  [
   "¿Mis datos o los de mi móvil salen en algún momento de mi ordenador?",
   "No. Todo ocurre en tu ordenador: la copia del móvil, el análisis y el informe. La copia es temporal y se borra al cerrar la app, y en iPhone ni siquiera copiamos tus fotos ni tus vídeos. La app solo consulta en internet dos cosas: las listas de indicadores de spyware, firmadas digitalmente para que nadie pueda alterarlas por el camino, y el número de la última versión publicada, para avisarte si hay una nueva. Nunca enviamos a Enigm ni a nadie nada sobre ti, tu móvil o el resultado. Además, el programa que analiza los datos del móvil se ejecuta aislado del resto del ordenador: no puede conectarse a internet ni abrir tus archivos."
  ],
  [
   "¿Qué busca exactamente Enigm Scan dentro de mi móvil?",
   "Busca rastros que dejan familias de spyware conocidas, como Pegasus, Predator o Candiru, y de las apps de stalkerware que se usan para espiar a una pareja o a un familiar: dominios a los que se conectan, procesos y archivos que instalan, perfiles y configuraciones que modifican. Son más de 12.000 indicadores documentados en investigaciones forenses públicas, y los comparamos con los mensajes, el historial de navegación, las apps, los procesos y la configuración de tu móvil. Para ello usamos MVT, el motor forense de código abierto que emplean investigadores de seguridad de todo el mundo. Además busca spyware aún sin documentar: en Android, apps que se ocultan y reúnen funciones de espionaje, que se instalaron desde un ordenador o que son copias de apps conocidas firmadas por otra persona, procesos con root dentro del aislamiento de una app o que ejecutan programas desde almacenamiento escribible, apps escondidas de la lista de apps y protecciones como Play Protect desactivadas; en iPhone, programas que se ejecutan desde carpetas donde iOS nunca ejecuta código, código que corre fuera de los programas firmados, procesos que se saltan la firma o que arranca una app, programas con nombres disfrazados de los de iOS, mensajes borrados como los borra un ataque, adjuntos disfrazados de imagen, y señales de jailbreak; y en todos, enlaces que imitan a servicios conocidos y servidores gratuitos que el spyware usa para enviar lo que roba. También reconoce el aviso oficial de Apple cuando detecta un ataque dirigido contra tu iPhone. Y te avisa si al móvil le faltan las últimas actualizaciones de seguridad. Aun así, ningún análisis puede garantizar que encuentre un ataque completamente nuevo."
  ],
  [
   "¿Detecta las apps espía que alguien cercano puede haber instalado?",
   "Sí. Además del spyware de alto nivel, buscamos stalkerware: apps comerciales que una pareja, un familiar o un conocido instala a escondidas para leer mensajes, ver la ubicación o escuchar llamadas. Las reconocemos por su nombre de paquete, por la huella de su archivo de instalación, por el certificado con el que están firmadas y por los servidores a los que se conectan, con la lista pública de Echap. En Android también avisamos de apps que se ocultan y reúnen permisos de espionaje, aunque no estén en ninguna lista. Las apps de control parental o de compartir ubicación salen como puntos a revisar, porque a veces se instalan a sabiendas."
  ],
  [
   "¿Cuánto tiempo tarda un análisis completo?",
   "Depende sobre todo de cuántos datos tenga tu móvil y de la velocidad del cable. Un iPhone muy lleno puede tardar alrededor de una hora en copiarse y unos minutos más en analizarse; un móvil con poco contenido termina bastante antes. Durante todo el proceso ves el progreso real que informa el propio móvil y el tiempo que lleva el análisis. Puedes seguir usando el ordenador mientras tanto y cancelar en cualquier momento; solo procura no desconectar el móvil hasta que termine la copia."
  ],
  [
   "¿Por qué el iPhone me pide «Confiar», mi código o una contraseña de copia?",
   "Son las medidas de seguridad del propio iPhone, no de Enigm Scan. «Confiar» y tu código autorizan que este ordenador pueda hacer una copia del móvil; el código lo escribes en la pantalla del iPhone y nosotros nunca lo vemos. Si alguna vez activaste las copias de seguridad cifradas, el iPhone las cifra con una contraseña propia, distinta de la de tu Apple ID, y te la pediremos para poder leer la copia. Esa contraseña se usa solo durante el análisis y no se guarda en ningún sitio."
  ],
  [
   "¿Qué es el análisis profundo del iPhone y es obligatorio?",
   "Es una opción que puedes marcar antes de empezar. Justo después de «Confiar», te pedimos pulsar a la vez los tres botones que te marcamos y soltarlos al notar la vibración. El iPhone genera entonces un registro de diagnóstico; cuando lo confirma, pulsas «Empezar análisis» y empieza la copia. De ese registro solo leemos los informes de fallos, el registro de apagado, la lista de procesos en marcha con su firma y el código que ejecutan, y qué programas se ejecutaron en los últimos días (nunca sus mensajes), donde spyware como Pegasus ha dejado huella, y el resto se borra. No mantengas los botones pulsados, porque llamarías a emergencias. Si no lo marcas, o pulsas «Seguir sin análisis profundo», el análisis sigue igual."
  ],
  [
   "¿Cómo activo la depuración USB en mi móvil Android?",
   "Abre Ajustes › Información del teléfono y toca siete veces seguidas «Número de compilación» hasta que aparezca el aviso de que ya eres desarrollador; en algunos móviles está dentro de «Información de software». Vuelve a Ajustes, entra en «Opciones de desarrollador» y activa «Depuración USB». Al conectar el cable, el móvil te preguntará si quieres permitir la depuración desde este ordenador: acéptalo. Cuando termines el análisis puedes desactivar la depuración USB y revocar las autorizaciones desde ese mismo menú."
  ],
  [
   "Si el resultado sale limpio, ¿significa que nadie me está espiando?",
   "Significa que no hemos encontrado rastros de ninguno de los spyware conocidos en los datos que revisamos, y eso ya es una comprobación seria. Pero ningún análisis puede garantizar al 100 % que un móvil está limpio: un ataque nuevo, aún sin documentar, o uno que haya borrado sus huellas podría pasar desapercibido. Si sigues teniendo motivos para sospechar, repite el análisis más adelante, cuando las listas de indicadores se hayan actualizado, o consulta con un especialista."
  ],
  [
   "¿Qué diferencia hay entre un indicio y un punto a revisar?",
   "Un indicio es algo que coincide con spyware conocido, como un dominio, una app o un archivo publicados por investigadores, o una app que combina ocultarse con funciones de espionaje. Un punto a revisar es un ajuste o una app poco habitual que no coincide con nada conocido y que también aparece en móviles sin infectar, como una app instalada fuera de una tienda, un proxy de red o un móvil sin sus últimas actualizaciones de seguridad. También salen así los dominios de spyware publicados hace años, que hoy pueden ser de otra persona. Solo los indicios cambian el resultado del análisis. Ante un punto a revisar, comprueba si lo reconoces; si no, consulta con un especialista."
  ],
  [
   "¿Qué debo hacer si el análisis encuentra indicios de spyware?",
   "Lo primero, mantener la calma: un indicio es una señal que merece revisión, no la confirmación de una infección. No borres nada, no actualices ni restaures el móvil, porque podrías destruir las pruebas que un experto necesita. Descarga el informe en PDF y guárdalo en un lugar seguro: al final incluye los pasos a seguir según lo que se haya encontrado. Después, contacta con un especialista en seguridad digital; si eres periodista, activista o trabajas en la sociedad civil, la línea de ayuda gratuita de Access Now puede orientarte."
  ],
  [
   "¿Cómo se actualiza Enigm Scan?",
   "Las listas de indicadores se actualizan solas: cada vez que abres la app descarga la última versión firmada y comprueba la firma antes de usarla. La app no se actualiza sola: cuando hay una versión nueva te lo dice al abrirla y te lleva a la página de descargas. Descarga la nueva y elimina la anterior; como no se instala, basta con borrar el archivo antiguo."
  ],
  [
   "¿Puedo analizar el móvil de otra persona?",
   "Solo si es tuyo o si su dueño te ha dado permiso de forma explícita. Antes de empezar te pedimos confirmarlo, porque revisar el móvil de otra persona sin su consentimiento puede vulnerar su intimidad y, en muchos países, ser ilegal. Si quieres ayudar a alguien a revisar su móvil, hazlo con esa persona delante y con su acuerdo."
  ],
  [
   "¿Cómo puedo protegerme de este tipo de ataques?",
   "Empieza por lo básico: mantén el móvil siempre actualizado, reinícialo con frecuencia y, si estás en riesgo, activa el Modo de Aislamiento del iPhone. Después, protege lo que más interesa a quien espía: tus conversaciones. Con Enigm, tus mensajes y llamadas viajan cifrados de extremo a extremo, puedes crear tu cuenta sin correo ni número de teléfono y la app se protege contra manipulaciones y dispositivos comprometidos. Además, Active Defense analiza tu móvil y su comportamiento de red en busca de spyware, sin inspeccionar tus comunicaciones protegidas."
  ],
  [
   "¿Qué es Enigm y qué ofrece además de Enigm Scan?",
   "Enigm es una empresa suiza de privacidad que crea herramientas para comunicarte y moverte con seguridad. Su app principal ofrece mensajería y llamadas cifradas de extremo a extremo, y con Enigm Server tu equipo puede tener su propio entorno de mensajería privado. Para el día a día también están Enigm eSIM, conectividad móvil solo de datos que puedes contratar sin verificación de identidad, y Enigm Gateway, un router diseñado para proteger tu red con VPN cifrada y protección DNS. Todo se gestiona desde Enigm Command."
  ],
  [
   "¿Y si necesito un móvil o un ordenador más protegido?",
   "Enigm OS es una plataforma de dispositivo segura, disponible en el Fairphone 6, que reduce la superficie de ataque, verifica sus actualizaciones y te da control sobre la red, el DNS y la privacidad del dispositivo. Para trabajar desde cualquier ordenador está Enigm Link, un USB sellado con apps para macOS, Windows y Linux que abre un entorno protegido solo después de validar el dispositivo y activar la VPN. Y para emergencias, Enigm Key es un dispositivo físico que envía una alerta SOS cifrada a tus contactos con solo pulsar un botón, sin desbloquear el móvil."
  ]
 ]
};
