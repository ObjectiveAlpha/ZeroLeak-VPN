/* Pictures of the learning page. Built from boxes and lines, so they follow theme, language and window size. */
"use strict";

(() => {
  const { h, icon, raw, state } = ZL;

  /** Text in the present language. */
  const t = (fa, en, ru) => ZL.prose({ fa, en, ru }[ZLi18n.language]);

  // ------------------------------------------------------------------ building blocks

  const node = (name, title, text, tone = "") => h("div.dg-node", { class: tone }, h("span.dg-mark", icon(name)), h("strong", title), text && h("small", text));
  /** A line between two boxes. Tones: safe, warn, stop, off; `closed` puts a barrier on it. */
  const link = (label, tone = "", closed = false) => h("div.dg-link", { class: `${tone} ${closed ? "closed" : ""}` }, label && h("small", label), h("i"));
  const flow = (...parts) => h("div.dg-flow", parts);
  const lane = (title, tone, ...parts) => h("div.dg-lane", h("div.dg-lane-title", { class: tone }, icon(tone === "safe" ? "check" : "warning"), title), flow(parts));
  const watcher = (title, text, tone) => h("div.dg-watcher", { class: tone }, icon("eye"), h("div", h("strong", title), h("small", text)));

  const pc = () => node("computer", t("کامپیوتر شما", "Your computer", "Ваш компьютер"));

  // ------------------------------------------------------------------ figures

  const FIGURES = {
    without: () => [
      t("بدون VPN: شرکت اینترنت می‌بیند به کدام سایت‌ها می‌روید و سایت‌ها هم آدرس واقعی شما را می‌بینند.", "Without a VPN: your provider sees which websites you open, and the websites see your real address.", "Без VPN провайдер видит, какие сайты вы открываете, а сайты видят ваш настоящий адрес."),
      h("div", flow(pc(), link(t("بدون محافظت", "in the open", "открыто"), "warn"), node("servers", t("شرکت اینترنت", "Internet provider", "Провайдер"), t("مثل پستچی محله", "like the post office", "как почтовое отделение"), "warn"), link(t("بدون محافظت", "in the open", "открыто"), "warn"), node("globe", t("سایت", "Website", "Сайт"))),
        h("div.dg-watchers",
          watcher(t("شرکت اینترنت چه می‌بیند؟", "What does the provider see?", "Что видит провайдер?"), t("کدام سایت‌ها را چه ساعتی باز می‌کنید و چقدر مصرف دارید. هر سایتی را هم بخواهد می‌تواند ببندد.", "Which websites you open, at what time, and how much data you use. It can also block any website it wants.", "Какие сайты вы открываете, когда и сколько трафика тратите. И может заблокировать любой сайт."), "warn"),
          watcher(t("سایت چه می‌بیند؟", "What does the website see?", "Что видит сайт?"), t("آدرس واقعی شما؛ یعنی کشور، شهر و شرکت اینترنتتان.", "Your real address, and with it your country, city and provider.", "Ваш настоящий адрес, а с ним страну, город и провайдера."), "warn")))],

    with: () => [
      t("با VPN: شرکت اینترنت فقط می‌بیند به یک سرور وصل هستید و سایت فقط آدرس آن سرور را می‌بیند.", "With a VPN: the provider only sees that you are connected to a server, and the website only sees the address of that server.", "С VPN провайдер видит только подключение к серверу, а сайт видит только адрес этого сервера."),
      h("div", flow(pc(), h("div.dg-tunnel", link(t("تونل رمزگذاری‌شده", "encrypted tunnel", "туннель"), "safe"), node("lock", t("شرکت اینترنت", "Internet provider", "Провайдер"), t("فقط اطلاعات رمزشده می‌بیند", "sees only encrypted data", "видит только шифр")), link("", "safe")), node("servers", t("سرور VPN", "VPN server", "VPN-сервер"), t("مثلاً در آلمان", "for example in Germany", "например, в Германии"), "safe"), link("", "safe"), node("globe", t("سایت", "Website", "Сайт"))),
        h("div.dg-watchers",
          watcher(t("شرکت اینترنت چه می‌بیند؟", "What does the provider see?", "Что видит провайдер?"), t("فقط اینکه به یک سرور وصل هستید و چقدر مصرف دارید. اسم سایت‌ها و محتوا را نمی‌بیند.", "Only that you are connected to a server, and how much data you use. The names of the websites and the content stay hidden.", "Только что вы подключены к серверу и сколько трафика тратите. Названия сайтов и содержимое скрыты."), "safe"),
          watcher(t("سایت چه می‌بیند؟", "What does the website see?", "Что видит сайт?"), t("آدرس و کشور سرور. آدرس واقعی شما را نمی‌بیند.", "The address and country of the server. Your real address stays hidden.", "Адрес и страну сервера. Ваш настоящий адрес скрыт."), "safe")))],

    layers: () => [
      t("مثل نامه‌ای که داخل چند پاکت است و هر پاکت را فقط گیرنده خودش می‌تواند باز کند.", "Like a letter in several envelopes, and each envelope can only be opened by the one it is meant for.", "Как письмо в нескольких конвертах, и каждый конверт может открыть только тот, кому он предназначен."),
      h("div.dg-envelopes",
        h("div.warn", h("span", t("پاکت اول: آدرس سرور VPN", "Outer envelope: address of the VPN server", "Внешний конверт: адрес VPN-сервера")), h("small", t("شرکت اینترنت فقط همین را می‌بیند", "The provider sees only this", "Провайдер видит только его")),
          h("div.safe", h("span", t("پاکت دوم: رمزگذاری VPN", "Second envelope: encryption of the VPN", "Второй конверт: шифрование VPN")), h("small", t("فقط سرور VPN می‌تواند بازش کند", "Only the VPN server can open it", "Открыть его может только VPN-сервер")),
            h("div.safe", h("span", t("پاکت سوم: رمزگذاری سایت (HTTPS)", "Third envelope: encryption of the website (HTTPS)", "Третий конверт: шифрование сайта (HTTPS)")), h("small", t("فقط خود سایت می‌تواند بازش کند. سرور VPN هم نمی‌تواند", "Only the website can open it. The VPN server cannot", "Открыть его может только сайт. VPN-сервер не может")),
              h("div.core", icon("lock"), t("پیام‌ها، رمزها و عکس‌های شما", "Your messages, passwords and photos", "Ваши сообщения, пароли и фотографии"))))))],

    killswitch: () => [
      t("Kill Switch مثل نگهبان جلوی در است: فقط به VPN اجازه عبور می‌دهد و اگر VPN قطع باشد، هیچ‌کس عبور نمی‌کند.", "The Kill Switch is like a doorman. It lets only the VPN pass, and while the VPN is down nobody passes.", "Kill Switch похож на швейцара. Он пропускает только VPN, а пока VPN не работает, не проходит никто."),
      h("div",
        lane(t("VPN وصل است", "The VPN is connected", "VPN подключён"), "safe", node("activity", t("همه برنامه‌ها", "All programs", "Все программы")), link(t("از داخل تونل", "inside the tunnel", "внутри туннеля"), "safe"), node("shield", "Kill Switch", t("فقط VPN اجازه عبور دارد", "only the VPN may pass", "проходит только VPN"), "safe"), link("", "safe"), node("globe", t("اینترنت", "Internet", "Интернет"))),
        lane(t("برنامه‌ای می‌خواهد بدون VPN وصل شود", "A program tries to connect without the VPN", "Программа пытается соединиться мимо VPN"), "warn", node("activity", t("یک برنامه", "A program", "Программа")), link(t("مستقیم", "directly", "напрямую"), "stop", true), node("block", "Kill Switch", t("جلویش را می‌گیرد", "stops it", "не пропускает"), "stop"), link("", "off"), node("globe", t("اینترنت", "Internet", "Интернет"), "", "off")),
        lane(t("VPN ناگهان قطع شد", "The VPN breaks suddenly", "VPN внезапно оборвался"), "warn", node("activity", t("همه برنامه‌ها", "All programs", "Все программы")), link(t("VPN قطع است", "the VPN is down", "VPN не работает"), "stop", true), node("block", "Kill Switch", t("اینترنت را بسته نگه می‌دارد", "keeps the internet closed", "держит интернет закрытым"), "stop"), link("", "off"), node("globe", t("اینترنت", "Internet", "Интернет"), "", "off")))],

    dns: () => [
      t("DNS دفترچه تلفن اینترنت است. هر کس جواب شما را بدهد، می‌فهمد سراغ کدام سایت می‌روید.", "DNS is the phone book of the internet. Whoever answers you knows which website you are looking for.", "DNS похож на телефонную книгу интернета. Тот, кто вам отвечает, знает, какой сайт вы ищете."),
      h("div",
        lane(t("بدون محافظت", "Without protection", "Без защиты"), "warn", node("computer", t("«آدرس یوتیوب چیست؟»", '"Where is YouTube?"', "«Где находится YouTube?»")), link(t("بدون رمزگذاری", "not encrypted", "открыто"), "warn"), node("eye", t("DNS شرکت اینترنت", "Provider's DNS", "DNS провайдера"), t("سؤال را می‌بیند، ثبت می‌کند و گاهی جواب اشتباه می‌دهد", "sees the question, records it, and sometimes gives a wrong answer", "видит вопрос, записывает его и иногда отвечает неверно"), "warn"), link(t("جواب", "answer", "ответ"), "warn"), node("globe", t("سایت، یا صفحه فیلترینگ", "The website, or a block page", "Сайт или страница блокировки"))),
        lane(t("با ZeroLeak", "With ZeroLeak", "С ZeroLeak"), "safe", node("computer", t("«آدرس یوتیوب چیست؟»", '"Where is YouTube?"', "«Где находится YouTube?»")), link(t("از داخل تونل", "inside the tunnel", "внутри туннеля"), "safe"), node("servers", t("سرور VPN", "VPN server", "VPN-сервер"), "", "safe"), link(t("با HTTPS", "over HTTPS", "через HTTPS"), "safe"), node("book", "DNS 1.1.1.1", t("فقط آدرس سرور VPN را می‌بیند", "sees only the address of the VPN server", "видит только адрес VPN-сервера"), "safe")),
        lane(t("برنامه‌ای که DNS خودش را دارد", "A program with a DNS of its own", "Программа со своим DNS"), "warn", node("activity", t("برنامه", "Program", "Программа")), link(t("سؤال از 8.8.8.8", "question to 8.8.8.8", "вопрос к 8.8.8.8"), "warn"), node("shield", t("تونل", "Tunnel", "Туннель"), t("سؤال را می‌گیرد و خودش جواب را پیدا می‌کند", "catches the question and finds the answer itself", "перехватывает вопрос и сам находит ответ"), "safe"), link("", "safe"), node("book", "DNS 1.1.1.1", "", "safe")))],

    doors: () => {
      const door = (name, what, how) => h("div.dg-door", h("div.dg-door-frame", icon("lock")), h("div", h("strong", name), h("p", h("b", t("مشکل: ", "Problem: ", "Проблема: ")), what), h("p", h("b", t("راه‌حل: ", "Solution: ", "Решение: ")), how)));
      return [
        t("راه‌هایی که آدرس یا مکان شما را لو می‌دهند و خیلی از VPNها آن‌ها را نمی‌بندند.", "Ways that give away your address or your location, and that many VPNs leave open.", "Пути, которые выдают ваш адрес или местоположение. Многие VPN оставляют их открытыми."),
        h("div.dg-doors",
          door("WebRTC", t("مرورگر برای تماس تصویری، آدرس واقعی شما را از سروری به نام STUN می‌پرسد و سایت هم می‌تواند آن را ببیند.", "For video calls, the browser asks a server called STUN for your real address, and the website can see the answer.", "Для видеозвонков браузер узнаёт ваш настоящий адрес у сервера STUN, и сайт может увидеть ответ."), t("ارتباط با سرورهای STUN بیرون از VPN بسته می‌شود. در حالت نگهبان، این قابلیت در خود مرورگرها هم محدود می‌شود.", "Connections to STUN servers outside the VPN are blocked. With Guardian, the browsers limit this feature as well.", "Соединения с серверами STUN мимо VPN блокируются. В режиме «Страж» эту функцию ограничивают и сами браузеры.")),
          door("IPv6", t("در اینترنت دو نوع آدرس هست: IPv4 قدیمی و IPv6 جدید. بعضی VPNها فقط نوع قدیمی را پوشش می‌دهند و نوع جدید بیرون از VPN می‌ماند.", "The internet has two kinds of addresses: the old IPv4 and the new IPv6. Some VPNs only cover the old kind, and the new one stays outside.", "В интернете два вида адресов: старый IPv4 и новый IPv6. Некоторые VPN охватывают только старый, а новый остаётся снаружи."), t("هر دو نوع از VPN عبور می‌کنند و بیرون از آن بسته هستند.", "Both kinds go through the VPN and are blocked outside of it.", "Оба вида идут через VPN, а мимо него заблокированы.")),
          door("Teredo, 6to4, ISATAP", t("سه قابلیت قدیمی ویندوز که ممکن است IPv6 را بدون اینکه متوجه شوید، بیرون از VPN بفرستند.", "Three old features of Windows that can carry IPv6 past the VPN without your notice.", "Три старые функции Windows, которые могут незаметно пропустить IPv6 мимо VPN."), t("Kill Switch اجازه نمی‌دهد هیچ برنامه‌ای از این راه‌ها به اینترنت وصل شود.", "The Kill Switch lets no program reach the internet this way.", "Kill Switch не выпускает в интернет этим путём ни одну программу.")),
          door("LLMNR, NetBIOS", t("وقتی ویندوز آدرس اسمی را پیدا نمی‌کند، گاهی آن را از همه دستگاه‌های همان شبکه می‌پرسد و آن‌ها می‌فهمند دنبال چه هستید.", "When Windows cannot find the address of a name, it sometimes asks every device in the same network, and they learn what you are looking for.", "Если Windows не находит адрес по имени, она иногда спрашивает все устройства в сети, и те узнают, что вы ищете."), t("تا وقتی وصل هستید، جلوی این پرسش‌ها گرفته می‌شود.", "These questions are blocked while you are connected.", "Пока вы подключены, такие вопросы блокируются.")),
          door(t("مکان‌یابی", "Location service", "Служба геолокации"), t("ویندوز و مرورگر می‌توانند از روی وای‌فای‌های اطراف، جای شما را با چند متر خطا پیدا کنند. برای این کار به IP نیازی ندارند.", "Windows and browsers can find your place from the Wi-Fi networks around you, to within a few meters. They do not need your IP for this.", "Windows и браузеры могут с точностью до нескольких метров найти вас по сетям Wi-Fi вокруг. IP для этого не нужен."), t("همراه با ساعت و منطقه، سرویس مکان‌یابی ویندوز هم متوقف می‌شود. در حالت نگهبان، مرورگرها هم نمی‌توانند مکان شما را به سایت‌ها بدهند.", "Together with the change of clock and region, the location service of Windows is paused. With Guardian, browsers cannot give your location to websites either.", "Вместе со сменой часов и региона приостанавливается служба геолокации Windows. В режиме «Страж» и браузеры не могут сообщить сайтам, где вы."))),
      ];
    },

    identity: () => [
      t("سایت‌ها فقط به IP نگاه نمی‌کنند. اگر ساعت و منطقه کامپیوتر با IP جور نباشد، شک می‌کنند.", "Websites look at more than your IP. They become suspicious when the clock and region of the computer do not fit it.", "Сайты смотрят не только на IP. Если часы и регион компьютера ему не соответствуют, это вызывает подозрение."),
      h("div.dg-pair",
        h("div.dg-card.warn", h("h4", t("ناهماهنگ", "They do not fit", "Не совпадают")), h("dl", h("dt", "IP"), h("dd", t("آلمان", "Germany", "Германия")), h("dt", t("ساعت", "Clock", "Часы")), h("dd", t("تهران", "Tehran", "Москва")), h("dt", t("منطقه", "Region", "Регион")), h("dd", t("ایران", "Iran", "Россия"))), h("p", t("سایت: این کاربر احتمالاً VPN دارد.", "Website: this person probably uses a VPN.", "Сайт: этот человек, скорее всего, использует VPN."))),
        h("div.dg-card.safe", h("h4", t("هماهنگ", "They fit", "Совпадают")), h("dl", h("dt", "IP"), h("dd", t("آلمان", "Germany", "Германия")), h("dt", t("ساعت", "Clock", "Часы")), h("dd", t("برلین", "Berlin", "Берлин")), h("dt", t("منطقه", "Region", "Регион")), h("dd", t("آلمان", "Germany", "Германия"))), h("p", t("سایت: یک بازدیدکننده معمولی.", "Website: an ordinary visitor.", "Сайт: обычный посетитель."))))],

    strict: () => {
      const step = (title, text, tone = "") => h("li", { class: tone }, h("div", h("strong", title), h("p", text)));
      return [
        t("مراحل اتصال در حالت نگهبان. از خط قرمز به بعد، هیچ برنامه‌ای نمی‌تواند بیرون از VPN به اینترنت وصل شود.", "The steps of connecting with Guardian. From the red line on, no program can reach the internet outside the VPN.", "Шаги подключения в режиме «Страж». После красной линии ни одна программа не может выйти в интернет мимо VPN."),
        h("ol.dg-timeline",
          step(t("ذخیره تنظیمات ویندوز", "Save the Windows settings", "Сохранить настройки Windows"), t("ساعت، منطقه و DNS ذخیره می‌شود تا بعداً به حالت قبل برگردد، حتی اگر وسط کار برق برود.", "Clock, region and DNS are saved so that they can come back later, even after a power cut.", "Часы, регион и DNS сохраняются, чтобы их можно было вернуть даже после отключения электричества.")),
          step(t("پیدا کردن و تست سرور", "Find and test the server", "Найти и проверить сервер"), t("اول پینگ سرور و بعد کارکرد آن با یک درخواست کوچک بررسی می‌شود. اگر فیلتر باشد، روش‌های ضدفیلتر یکی‌یکی امتحان می‌شوند.", "First the ping of the server is measured, then a small request goes through it. If it is filtered, the methods against filtering are tried one by one.", "Сначала измеряется пинг сервера, потом через него проходит небольшой запрос. Если сервер блокируют, по очереди пробуются способы обхода.")),
          step(t("بررسی کشور سرور (فقط در حالت نگهبان)", "Check the country of the server (only with Guardian)", "Проверить страну сервера (только в режиме «Страж»)"), t("اگر سایت‌ها با این سرور شما را در کشور خودتان یا یک کشور تحریم‌شده ببینند، برنامه وصل نمی‌شود. ویندوز هنوز از این سرور استفاده نکرده است.", "If websites would see you in your own country or in a sanctioned one, the app does not connect. Windows has not used this server yet.", "Если сайты увидели бы вас в вашей стране или в стране с ограничениями, программа не подключается. Windows этим сервером ещё не пользовалась.")),
          step(t("روشن شدن Kill Switch", "Turn on the Kill Switch", "Включить Kill Switch"), t("ویندوز جلوی همه ارتباط‌ها با بیرون را می‌گیرد. فقط سه راه باز می‌ماند: هسته VPN، تست سرورهای شما با خود ZeroLeak، و گرفتن آدرس از مودم. بعد برنامه بررسی می‌کند که قفل واقعاً فعال شده باشد.", "Windows blocks every connection to the outside. Three ways stay open: the VPN core, ZeroLeak when it tests your servers, and getting an address from the router. Then the app checks that the lock is really active.", "Windows блокирует все соединения наружу. Открытыми остаются три пути: ядро VPN, сам ZeroLeak при проверке ваших серверов и получение адреса от роутера. Затем программа проверяет, что замок действует."), "line"),
          step(t("پنهان کردن مکان (فقط در حالت نگهبان)", "Hide the location (only with Guardian)", "Скрыть местоположение (только в режиме «Страж»)"), t("قبل از اینکه هیچ برنامه‌ای به اینترنت وصل شود، ساعت و منطقه عوض می‌شود و دسترسی مرورگرها به مکان بسته می‌شود.", "Before any program reaches the internet, clock and region are changed, and browsers lose their access to your location.", "Пока ни одна программа не вышла в интернет, меняются часы и регион, а браузеры теряют доступ к вашему местоположению.")),
          step(t("روشن شدن هسته و کارت شبکه مجازی", "Start the core and the virtual network card", "Запустить ядро и виртуальную сетевую карту"), t("از این به بعد ویندوز همه ترافیک اینترنت را به این کارت شبکه می‌فرستد و از آنجا وارد VPN می‌شود.", "From now on Windows sends all internet traffic to this network card, and from there it enters the VPN.", "С этого момента Windows отправляет весь интернет-трафик на эту карту, а оттуда он попадает в VPN.")),
          step(t("امن کردن DNS", "Secure DNS", "Защитить DNS"), t("همه کارت‌های شبکه فقط از DNS داخل تونل استفاده می‌کنند و حافظه قبلی DNS پاک می‌شود.", "All network cards use only the DNS inside the tunnel, and the old DNS memory of Windows is cleared.", "Все сетевые карты используют только DNS внутри туннеля, а старый кэш DNS в Windows очищается.")),
          step(t("تست تونل", "Test the tunnel", "Проверить туннель"), t("برنامه از داخل تونل یک درخواست واقعی می‌فرستد. تا جوابش نیاید، نمی‌نویسد وصل شده‌اید.", "The app sends a real request through the tunnel. Until the answer arrives, it does not say that you are connected.", "Программа отправляет через туннель настоящий запрос. Пока ответа нет, она не пишет, что вы подключены.")),
          step(t("بررسی دائمی", "Keep checking", "Продолжать проверки"), t("سالم بودن اتصال هر چند ثانیه بررسی می‌شود. در حالت نگهبان، Kill Switch، DNS، ساعت و مرورگرها هم بررسی می‌شوند.", "The connection is checked every few seconds. With Guardian, the Kill Switch, DNS, the clock and the browsers are checked too.", "Подключение проверяется каждые несколько секунд. В режиме «Страж» проверяются ещё Kill Switch, DNS, часы и браузеры."), "safe")),
      ];
    },

    drop: () => [
      t("سرور از کار افتاده است. چرا آدرس شما لو نمی‌رود؟", "The server has stopped working. Why does your address not leak?", "Сервер перестал работать. Почему ваш адрес не утекает?"),
      h("ol.dg-story",
        h("li.safe", icon("check"), h("strong", t("وصل", "Connected", "Подключено")), h("small", t("همه چیز از سرور ۱ عبور می‌کند", "Everything goes through server 1", "Всё идёт через сервер 1"))),
        h("li.stop", icon("cross"), h("strong", t("سرور ۱ قطع شد", "Server 1 stops", "Сервер 1 отказал")), h("small", t("Kill Switch از قبل روشن بوده، پس برنامه‌ها فقط منتظر می‌مانند", "The Kill Switch was already on, so the programs simply wait", "Kill Switch уже был включён, поэтому программы просто ждут"))),
        h("li.warn", icon("activity"), h("strong", t("پیدا کردن سرور سالم", "Find a working server", "Поиск рабочего сервера")), h("small", t("در این مدت فقط خود ZeroLeak می‌تواند با سرورهای شما ارتباط بگیرد", "Meanwhile only ZeroLeak itself can reach your servers", "В это время связаться с вашими серверами может только сам ZeroLeak"))),
        h("li.safe", icon("check"), h("strong", t("سرور ۲", "Server 2", "Сервер 2")), h("small", t("دوباره وصل شدید و کارتان ادامه پیدا می‌کند", "You are connected again, and your work goes on", "Вы снова подключены и можете продолжать"))))],

    direct: () => {
      const shop = ZLi18n.language === "ru" ? "ozon.ru" : "digikala.com";
      const row = (host, tone, label, end, note) => h("div.dg-route", { class: tone }, h("span.mono.ltr", raw(host)), link(label, tone), h("div", h("strong", end), h("small", note)));
      return [
        t("VPN وصل می‌ماند و برنامه برای هر آدرس تصمیم می‌گیرد که مستقیم باز شود یا از VPN عبور کند.", "The VPN stays connected, and the app decides for every address whether it opens directly or through the VPN.", "VPN остаётся подключённым, а программа для каждого адреса решает, открыть его напрямую или через VPN."),
        h("div",
          row(shop, "warn", t("در فهرست شماست", "in your list", "в вашем списке"), t("مستقیم", "Directly", "Напрямую"), t("آدرس واقعی شما را می‌بیند، چون خودتان اضافه‌اش کرده‌اید", "sees your real address, because you added it yourself", "видит ваш настоящий адрес, потому что вы сами его добавили")),
          row(`api.${shop}`, "warn", t("زیردامنه همان سایت", "subdomain of the same website", "поддомен того же сайта"), t("مستقیم", "Directly", "Напрямую"), t("خودبه‌خود حساب می‌شود و لازم نیست اضافه‌اش کنید", "is included automatically, you do not have to add it", "включён автоматически, добавлять не нужно")),
          row("youtube.com", "safe", t("در فهرست نیست", "not in the list", "нет в списке"), t("از VPN", "Through the VPN", "Через VPN"), t("آدرس واقعی شما را نمی‌بیند", "does not see your real address", "не видит ваш настоящий адрес")),
          row(`${shop}.evil.net`, "safe", t("فقط شبیه است", "only looks similar", "просто похож"), t("از VPN", "Through the VPN", "Через VPN"), t("یک سایت دیگر است، چون آخر آدرسش فرق دارد", "is a different website, because its address ends differently", "это другой сайт, потому что конец адреса другой"))),
      ];
    },

    guardian: () => {
      const step = (name, title, text, tone = "") => h("li", { class: tone }, h("span.dg-mark", icon(name)), h("strong", title), h("small", text));
      return [
        t("تا وقتی وصل هستید، نگهبان هوشمند این چهار کار را مدام تکرار می‌کند.", "As long as you are connected, Guardian repeats these four steps.", "Пока вы подключены, Страж повторяет эти четыре шага."),
        h("div",
          h("ol.dg-cycle",
            step("eye", t("بررسی", "Look", "Смотрит"), t("تنظیمات ویندوز هر ۴ ثانیه، و آدرسی که سایت‌ها از شما می‌بینند هر یک دقیقه", "The settings of Windows every 4 seconds, and the address that websites see every minute", "Настройки Windows каждые 4 секунды, а адрес, который видят сайты, каждую минуту")),
            step("quality", t("مقایسه", "Compare", "Сравнивает"), t("با وضعیت درستی که هنگام اتصال ثبت شده، و با پینگ معمول این سرور", "With the correct state from the moment of connecting, and with the usual ping of this server", "С правильным состоянием, записанным при подключении, и с обычным пингом этого сервера")),
            step("bolt", t("تصمیم", "Decide", "Решает"), t("مشکل چقدر جدی است؟ می‌شود درستش کرد؟", "How serious is the problem? Can it be repaired?", "Насколько серьёзна проблема? Можно ли её исправить?")),
            step("repair", t("اقدام", "Act", "Действует"), t("درست کردن مشکل، یا بستن اینترنت و رفتن به یک سرور دیگر", "Repair it, or block the internet and move to another server", "Исправляет её или блокирует интернет и переходит на другой сервер"))),
          h("div.dg-pair",
            h("div.dg-card.safe", h("h4", t("چه چیزهایی را درست می‌کند؟", "What does it repair?", "Что он исправляет?")), h("p", t("برداشته شدن Kill Switch، عوض شدن DNS، ساعت یا منطقه، و باز شدن دسترسی مرورگر به مکان", "A Kill Switch that was removed, a DNS, clock or region that was changed, and a browser that got access to your location again", "Снятый Kill Switch, изменённые DNS, часы или регион и браузер, который снова получил доступ к вашему местоположению"))),
            h("div.dg-card.stop", h("h4", t("چه وقت فوراً اینترنت را می‌بندد؟", "When does it block the internet at once?", "Когда он сразу блокирует интернет?")), h("p", t("وقتی سایت‌ها شما را در کشور خودتان یا یک کشور تحریم‌شده ببینند، WebRTC آدرس واقعی‌تان را نشان بدهد، یا Kill Switch بعد از سه بار تعمیر باز هم برداشته شود", "When websites see you in your own country or in a sanctioned one, when WebRTC shows your real address, or when the Kill Switch is removed again after three repairs", "Когда сайты видят вас в вашей стране или в стране с ограничениями, когда WebRTC показывает ваш настоящий адрес или когда Kill Switch после трёх исправлений снова сняли"))))),
      ];
    },

    restore: () => [
      t("قبل از هر تغییر، تنظیمات فعلی ذخیره می‌شود.", "The present settings are saved before every change.", "Перед каждым изменением текущие настройки сохраняются."),
      h("div", flow(node("computer", t("ویندوز شما", "Your Windows", "Ваша Windows"), t("ساعت، منطقه، DNS", "clock, region, DNS", "часы, регион, DNS")), link(t("ذخیره قبل از تغییر", "saved before the change", "копия")), node("logs", t("بکاپ", "Backup", "Резервная копия"), t("روی همین کامپیوتر", "on this computer", "на этом компьютере"), "safe"), link(t("بعد از قطع VPN", "after disconnecting", "после отключения"), "safe"), node("computer", t("ویندوز شما", "Your Windows", "Ваша Windows"), t("مثل قبل، بعد از مقایسه با بکاپ", "as before, compared with the backup", "как раньше, сверено с копией"), "safe")))],

    modes: () => {
      const keys = Object.keys(ZL.MODE_SWITCHES);
      const modes = state.modes.filter((m) => m.builtin);
      return [
        t("در هر حالت چه چیزهایی روشن است؟ (تغییرهای خودتان هم حساب شده است)", "What is switched on in each mode? (including your own changes)", "Что включено в каждом режиме? (с учётом ваших изменений)"),
        h("div.table-wrap.dg-modes", h("table",
          h("thead", h("tr", h("th", h("span", t("محافظت", "Protection", "Защита"))), modes.map((m) => h("th", h("span", ZL.modeShortName(m)))))),
          h("tbody",
            keys.map((key) => h("tr", h("th", { scope: "row" }, ZL.MODE_SWITCHES[key][0]), modes.map((m) => h("td", m.values[key] ? icon("check", "safe") : h("i.dot"))))),
            h("tr", h("th", { scope: "row" }, t("بررسی و تعمیر دائمی", "Constant checks and repairs", "Постоянные проверки и исправления")), modes.map((m) => h("td", m.id === "guardian" ? icon("check", "safe") : h("i.dot")))))))];
    },
  };

  /** A figure with its caption, or null for an unknown name. */
  ZL.figure = (name) => {
    if (!FIGURES[name]) return null;
    const [caption, content] = FIGURES[name]();
    return h("figure.dg", { "data-figure": name }, h("figcaption", caption), content);
  };
  ZL.FIGURE_NAMES = Object.keys(FIGURES);
})();
