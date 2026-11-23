"""Reproducible offline deck: editable OOXML, SVG/HTML and PDF. No installed dependencies beyond Pillow."""
from pathlib import Path
import json, math, base64, html, re, zipfile
from PIL import Image, ImageDraw, ImageFont
ROOT=Path(__file__).resolve().parents[3]; OUT=ROOT/'docs/defense'; BUILD=ROOT/'reports/defense-build-20261123'; BUILD.mkdir(parents=True,exist_ok=True)
W,H=1280,720
NAVY='142640'; BLUE='2563EB'; MUTED='5C6B80'; LIGHT='EEF3FA'; LINE='D6DFEC'; TEAL='087F8C'; RED='CC5155'; GOLD='D69D2A'; WHITE='FFFFFF'
FONT='/System/Library/Fonts/Supplemental/Arial.ttf'; BOLD='/System/Library/Fonts/Supplemental/Arial Bold.ttf'
slides=[]; ops=[]
def font(s,b=False):return ImageFont.truetype(BOLD if b else FONT,round(s))
def rect(x,y,w,h,c=LIGHT):ops.append(dict(kind='rect',x=x,y=y,w=w,h=h,c=c))
def text(t,x,y,w=1128,s=28,c=NAVY,b=False):
 lines=[]
 for p in t.split('\n'):
  line=''
  for word in p.split(' '):
   trial=(line+' '+word).strip()
   if font(s,b).getlength(trial)>w and line:lines.append(line);line=word
   else:line=trial
  lines.append(line)
 h=len(lines)*s*1.25
 assert x>=0 and y>=0 and x+w<=1281 and y+h<=721,(t,x,y,w,h)
 ops.append(dict(kind='text',text='\n'.join(lines),x=x,y=y,w=w,h=h+4,s=s,c=c,b=b))
 return h

def start(title,sub='',notes='',sources=''):
 global ops
 ops=[];slides.append(dict(title=title,notes=notes,sources=sources,ops=ops,table=None,lines=[],refs=[]))
 text(title,76,60,1128,43,b=True)
 if sub:text(sub,78,122,1120,21,MUTED)
 rect(76,665,1128,1,LINE);text('AFM SecureCode',76,681,300,14,MUTED);text(f'{len(slides):02d}',1165,679,40,16,MUTED)
def foot(t):text(t,78,612,1120,18,MUTED)
def cols(items,y=230):
 cw=1080/len(items)
 for i,(head,body) in enumerate(items):
  x=78+i*cw;rect(x,y-22,42,4,BLUE);text(head,x,y,cw-35,29,b=True);text(body,x,y+88,cw-40,24,MUTED)
def node(x,y,w,title,body='',color=LIGHT):
 rect(x,y,w,102,color);text(title,x+18,y+16,w-36,23,b=True)
 if body:text(body,x+18,y+53,w-36,18,MUTED)
def connector(x,y,w):rect(x,y,w,3,BLUE);ops.append(dict(kind='triangle',x=x+w-2,y=y-5,w=12,h=13,c=BLUE))
def image(path,x,y,w,h):ops.append(dict(kind='image',path=str(path),x=x,y=y,w=w,h=h))

start('AFM SecureCode',notes='Цель проекта — автоматизировать технические проверки приложения и сделать результаты удобными для разбора. Это пилотный вспомогательный инструмент. Собственный SAST-движок не создаём. Данные презентации актуализированы 23 ноября 2026.',sources='docs/03-capabilities-and-architecture.md; lab/security-demo/README.md')
image(ROOT/'infra/defectdojo/ui/brand/kazakhstan-emblem.png',78,175,92,92)
text('Безопасность кода\nв процессе разработки',78,310,1100,56,b=True)
text('Проверка коммита. Доказательства. Решение специалиста.',80,487,1100,27,MUTED)
text('Пилотная версия / 23 ноября 2026',80,580,1050,20,BLUE)

start('Сигналов много. Контекст теряется.', 'Проблема команды при ежедневных изменениях',notes='При десятках push общий список предупреждений смешивает версии кода, повторные обнаружения и решения. Серьёзность из сканера не доказывает реальную эксплуатацию. Нужны идентичность коммита, полнота проверки и приоритет ручного разбора.',sources='docs/03-capabilities-and-architecture.md')
cols([('Разрозненные проверки','Код, зависимости и секреты требуют разных инструментов.'),('Повторная работа','Один участок появляется в нескольких запусках.'),('Неясная ответственность','Без автора, версии и решения сложно проверить результат.')])
rect(78,490,1120,80,LIGHT);text('Цена проблемы: позднее обнаружение и потеря важных сигналов.',100,510,1070,27,b=True)

start('Один процесс проверки и разбора','Готовые движки внутри управляемого CI-сценария',notes='SecureCode выбирает профиль, запускает инструменты параллельно, проверяет техническую полноту, нормализует отчёты, скрывает значения секретов и публикует результаты. DefectDojo хранит историю, права и решения. Экономия времени разбора пока не измерена на рабочей команде.',sources='docs/03-capabilities-and-architecture.md')
cols([('Разработчику','Место в коде, причина сигнала и рекомендации для проверки.'),('Тимлиду','Приоритетная очередь и отдельное решение по каждому случаю.'),('Команде ИБ','История запусков и воспроизводимая отчётность.')])
foot('Сигнал сканера служит основанием для проверки. Уязвимость подтверждает специалист.')

start('Какие риски покрывает проверка','Три независимых направления',notes='Примеры категорий не означают полное покрытие всех реализаций. SAST зависит от правил и модели потока данных. Trivy зависит от определимых версий и базы CVE. Gitleaks не подтверждает работоспособность найденного ключа.',sources='docs/02-tools-and-evidence.md; docs/04-limitations-and-roadmap.md')
for y,a,b in [(205,'Исходный код','SQL-инъекции, команды ОС, пути, XML и десериализация'),(315,'Зависимости','Известные CVE компонентов с определимой версией'),(425,'Секреты','Значения, похожие на ключи API и токены сервисов')]:
 text(a,78,y,280,28,b=True);text(b,390,y,800,27,MUTED);rect(78,y+77,1120,1,LINE)
foot('Бизнес-логика, модель прав и безопасность production требуют отдельной проверки.')

start('Архитектура: CI проверяет, Dojo хранит','Исходный код анализируется на Runner',notes='Схема упрощает существующие диаграммы docs/image. Runner делает checkout конкретного SHA. SecureCode запускает контейнеры, валидирует и нормализует JSON. Артефакты остаются в GitLab. Разрешённый protected default branch отправляет отчёты в API Dojo. Django/UI используют его PostgreSQL, фоновые задачи обслуживают Celery и Valkey. Постоянный API-сервис самого SecureCode не требуется.',sources='docs/03-capabilities-and-architecture.md; docs/image/afm-securecode-architecture.png')
node(78,210,230,'GitLab','Репозиторий и SHA');connector(308,259,46);node(366,210,330,'Runner + SecureCode','Профиль и снимок исходников');connector(696,259,45);node(753,210,445,'Контейнеры сканеров','OpenGrep / Trivy / Gitleaks')
node(78,403,335,'Нормализация','Покрытие, редактирование секретов');connector(413,452,45);node(470,403,320,'Артефакты GitLab','JSON, Markdown, сведения о запуске');connector(790,452,45);node(847,403,351,'API DefectDojo','Django UI + PostgreSQL');rect(975,312,3,40,BLUE);rect(245,350,733,3,BLUE);rect(245,350,3,44,BLUE)
foot('Публикация связана с конкретным запуском. UI и БД работают отдельно от CI job.')

start('Почему выбраны эти инструменты',notes='OpenGrep выбран после сравнения одинакового Java Community-набора. Trivy и Gitleaks дополняют SAST, а Dojo обеспечивает управление. SpotBugs + FindSecBugs опционален по готовому байткоду и в текущем демо не запускается. Лицензия закреплённых Community-правил отдельная от лицензии движка.',sources='docs/02-tools-and-evidence.md; docs/defense/sources.md')
rows=[('OpenGrep 2.0.0','Исходники без обязательной сборки','Ограничения потоков данных'),('Trivy 0.69.3','Готовая база CVE','Зависит от сведений о версиях'),('Gitleaks 8.30.0','Детекторы ключей и токенов','Текущие файлы, возможны пропуски'),('DefectDojo','Права, история и решения','Отдельный сервис для обслуживания')]
for i,(a,b,c) in enumerate(rows):
 y=195+i*94;text(a,78,y,285,26,b=True);text(b,385,y,390,23);text(c,820,y,380,22,MUTED);rect(78,y+67,1120,1,LINE)
foot('SpotBugs + FindSecBugs: дополнительный Java-анализ при наличии скомпилированных классов.')

start('Почему перешли на OpenGrep','OWASP Benchmark Java, 2 740 размеченных случаев',notes='Исторический baseline. Одинаковые правила, 1415 опасных и 1325 безопасных случаев. Сопоставление по файлу/CWE — наша методика, не официальный scorecard. Semgrep: TP1248 FN167 FP549 TN776, 112.49с. OpenGrep default: TP1275 FN140 FP511 TN814, 28.50с. Intrafile: TP1296 FN119 FP307 TN1018, 33.67с. Время единичного запуска, не SLA. Новые локальные поправки отдельно не переоценивались на всём benchmark.',sources='docs/02-tools-and-evidence.md; docs/archive/04-results/five-project-java-evaluation.md')
text('Ложные сигналы (FP)',78,190,590,26,b=True)
for i,(name,n) in enumerate([('Semgrep CE',549),('OpenGrep',511),('OpenGrep intrafile',307)]):
 y=250+i*85;text(name,78,y,260,22);rect(350,y,n*.62,30,BLUE if i==2 else 'BBC9DE');text(str(n),365+n*.62,y,85,24,b=True)
text('1 296',855,220,300,64,BLUE,True);text('опасных случаев найдено\nиз 1 415',858,300,300,24)
text('119 пропущено',858,395,310,28,RED,True)
text('33,67 с',858,460,300,36,b=True);text('один запуск intrafile',858,511,300,20,MUTED)
foot('Сравнение относится к этому набору. На новом проекте остаются ложные сигналы и пропуски.')

start('Два сценария GitLab CI','Профиль проверки задаёт конфигурация pipeline',notes='Pipeline — выполнение job для версии исходников, он не создаёт commit. MR fast запускает SAST и Secrets, SCA пропускается. Protected default branch full публикует в Dojo. Текущий демо-стенд использует report-режим. Успешная job означает выполнение процедуры, а не отсутствие уязвимостей. Решение в Dojo не передаётся автоматически в gate. Старое расписание выключено.',sources='ci/; lab/security-demo/application/.gitlab-ci.yml; docs/05-runbook.md')
cols([('Merge Request','Быстрая обратная связь\nOpenGrep + Gitleaks\nОтчёт в артефактах CI'),('Основная ветка','Полная проверка\nSAST + SCA + Secrets\nИмпорт результатов в Dojo')],210)
rect(78,492,1120,80,LIGHT);text('Сейчас report-режим. Автоматический запрет merge отдельно не подключён.',100,512,1070,25,b=True)

start('Иерархия сохраняет контекст','История запусков и очередь текущих проблем решают разные задачи',notes='Верхний путь описывает происхождение наблюдения. Один коммит может иметь несколько запусков. Нижний путь описывает разбор. Категория объединяет случаи для навигации. Индивидуальный случай относится к конкретному месту, а наблюдение — к конкретному запуску и правилу. Отчёт лида собирается из результатов и решений, а не становится ещё одним сканером.',sources='docs/03-capabilities-and-architecture.md; docs/image/securecode-entity-hierarchy.png')
for i,(a,b) in enumerate([('Проект','Проверяемое приложение'),('Коммит','Версия и автор Git'),('Запуск','Время и профиль'),('Сканеры','Наблюдения правил')]):
 x=78+i*284;node(x,205,250,a,b)
 if i<3:connector(x+250,255,23)
for i,(a,b) in enumerate([('Категория','Например, SQL-инъекции'),('Случай','Конкретный фрагмент'),('Решение','Статус и обоснование'),('Отчёт лида','Сводка по проекту')]):
 x=78+i*284;node(x,407,250,a,b)
 if i<3:connector(x+250,457,23)
foot('Одно решение относится к одному случаю. Другой участок требует собственного разбора.')

start('80 CVE не должны выглядеть как 80 задач','Пример группировки зависимостей в текущем стенде',notes='Trivy выдал 80 записей CVE по 8 компонентам. Jackson-databind2.9.9 содержит59 CVE, остальные7компонентов21. Манифестодин. UI группирует по проекту, ветке, экосистеме, компоненту и версии. Это навигация для обновления, а не доказательство единой причины. Решения остаются по отдельным CVE и местам. Наименование число карточек/число сигналов должно явно указывать знаменатель.',sources='lab/security-demo/README.md; infra/defectdojo/ui/securecode_ui/case_cards.py; reports/controlled-demo/demo-verification.json')
text('80',78,206,330,96,BLUE,True);text('записей CVE',83,321,340,28)
text('8',520,206,330,96,TEAL,True);text('карточек компонентов',525,321,610,28)
text('Состав 80 записей',80,431,1000,25,b=True);rect(80,481,826,40,BLUE);rect(906,481,294,40,'BBC9DE');text('59: Jackson Databind',80,539,700,23);text('21: остальные',910,539,290,23,MUTED)
foot('Обновление компонента помогает закрыть несколько CVE. Применимость каждой CVE проверяется отдельно.')

start('Решение остаётся у конкретного случая','Демонстрация: четыре SQL-фрагмента одной категории',notes='Нельзя объявить безопасными все срабатывания одного правила. У четырёх SQL-мест разные карточки случаев. Решение false positive не отключает сканирование. Для SASTv2 повтор сохраняет решение только при совпадении идентичности и снимка/политики. Любое изменение снимка исходников может потребовать нового разбора. SCA/Secrets не имеют автоматического переноса решений между запусками. Архив скрывает запуск, не удаляет доказательства и не даёт разрешение на merge.',sources='docs/03-capabilities-and-architecture.md; lab/security-demo/README.md')
for i,(a,b,c) in enumerate([('SQL / CustomerSearch','Подтверждён','Устранить'),('SQL / OrderLookup','Ложный сигнал','Сохранить причину'),('SQL / InvoiceExport','Не разобран','Проверить контекст'),('SQL / AuditSearch','Не разобран','Проверить контекст')]):
 y=202+i*83;text(a,78,y,470,26,b=True);text(b,570,y,300,24,TEAL if i==1 else MUTED);text(c,920,y,280,23);rect(78,y+59,1120,1,LINE)
foot('Сценарий решений показан для объяснения. Эти статусы не являются результатами текущего демо.')

start('Отчётность ориентирована на проект','От текущей очереди к доказательствам конкретного запуска',notes='Платформа показывает проект, commitSHA, автораизGit и отдельно инициатораCI. Рабочая очередь не суммирует все исторические запуски. По каждому случаю видны место, правило, исходное пояснение и статус. Отчёт лида — черновик для проверки, не готовое заключение о безопасности. Сырой отчёт сохраняется для воспроизводимости.',sources='docs/03-capabilities-and-architecture.md; reports/controlled-demo/lead-report.md')
cols([('Текущая очередь','Открытые случаи\nПриоритет и статус\nКарточки и число сигналов'),('История проверки','Коммит и автор\nВремя и профиль\nПолнота каждого сканера'),('Решение и отчёт','Обоснование специалиста\nАвтор и время решения\nСводка для тимлида')],215)
foot('Полнота проверки, число карточек и число сигналов показываются раздельно.')

start('Что проверено на демонстрационном Java-проекте','Сохранённый pipeline #39, commit 17f8b0a',notes='Локальный контролируемый проект с инертными ловушками, без запуска приложения и установки его Maven-зависимостей. 26 обязательных ожиданий прошли. Известный недетектируемый вариант полностью квалифицированного ObjectInputStream явно сохранён как GAP-DESER-FQ. SafeконтролиSQL/SHA256/XML/env проверены только по ожидаемойкатегории. Gitleaks7записей6форматовсервисовAWSдаёт2записи. Эти числа не являются точностью на произвольном production-коде.',sources='reports/controlled-demo/demo-verification.json; lab/security-demo/README.md; http://127.0.0.1:8929/root/securecode-security-demo/-/pipelines/39')
for i,(n,label,c) in enumerate([('10','SAST-сигналов',BLUE),('80','CVE-записей',TEAL),('7','сигналов секретов',GOLD)]):
 x=78+i*385;text(n,x,213,340,91,c,True);text(label,x+3,330,340,27)
text('26 обязательных ожиданий выполнены',78,440,1120,34,b=True)
text('Известный пропуск: вариант java.io.ObjectInputStream',78,512,1120,26,RED)
foot('В наборе есть безопасные контрпримеры. Все ключи искусственные, значения скрыты в отчётах.')

start('Ночная проверка: полный снимок и свежие CVE','Предложенная структура расписания',notes='Идея использует штатные GitLab Pipeline Schedules с часовымпоясомAsia/Almaty. Новыйдемопроектнеимеетактивногорасписания, прежнеевыключено. Ночнойfullпроверяетmainдажебезpush,посколькуобновляетсяCVEбаза. Нужныresource_group/очередь,таймауты,изоляцияrunner,повтортолько техническихсбоев,контрольустаревшихзапусков. Неполныйимпортнеобнуляеточередьинеобъявляетпроблемыисправленными.',sources='docs/05-runbook.md; https://docs.gitlab.com/ci/pipelines/schedules/; https://docs.gitlab.com/ci/resource_groups/')
for i,(a,b) in enumerate([('Расписание','Например, 03:00 UTC+5'),('Full по main','Закреплённый SHA'),('Импорт и сводка','Отдельный запуск')]):
 x=78+i*385;node(x,210,350,a,b)
 if i<2:connector(x+350,260,23)
cols([('Зачем','Обновления базы CVE\nПолный охват после fast MR'),('Контроль','Очередь и лимиты ресурсов\nСбой отличается от нуля находок')],405)
foot('План следующего этапа. В текущем демонстрационном проекте расписание выключено.')

start('Уменьшение шума без потери обнаружений','Правила и решения развиваются независимо',notes='Исправлениеправилаулучшаетповедениесканера,сохранённоерешениеуменьшаетповторнуюручнуюработу. Длякаждойпоправкинужныопасныеибезопасныеконтрпримеры,проверкапропусковинастороннихпроектах. Нельзязаменятьэтоисключениямипоименамtable,файлампроектаилиглобальнымотключениемCWE. 0FPнацелевомнаборенеозначает0FPнаOWASP. Локальныепоправкинепубликуютсяавтоматическибезпроверки.',sources='docs/02-tools-and-evidence.md; scripts/test_community_regressions.py; scripts/community_patches.py')
cols([('Версии','Закреплённый движок\nСнимок Community-правил\nОтдельные локальные поправки'),('Проверка качества','Опасные и безопасные примеры\nTP / FP / FN / TN\nСравнение на других проектах'),('Повторный разбор','Решение по фрагменту\nИстория обоснований\nНовый контекст требует проверки')],210)
foot('Severity правила не доказывает критичность. Запрет merge требует отдельной проверенной политики.')

start('Ограничения перед рабочим внедрением','Текущее состояние: вспомогательный пилот',notes='Главныериски:ложныесрабатыванияипропуски,нетполногоанализмеждуфайламивнашемпрофиле,частичныйграфзависимостей,бизнеслогиканепокрытауниверсально. Локальныйshellrunnerдля доверенногостенда,неизоляциянедоверенныхMR. Нужнырезервныекопии/восстановление/RBAC/TLS/мониторинг/ретеншн. ЗакреплённыеCommunityправилаимеютSRL,отдельноотдвижка. KZматрицаdraft,автоматическойсертификациинет.',sources='docs/04-limitations-and-roadmap.md; controls/controls_kz.json; docs/defense/sources.md')
for i,(a,b) in enumerate([('Качество обнаружения','Остаются FP и FN. Полнота зависит от правил и входных данных.'),('Эксплуатация','Нужны изоляция Runner, резервные копии и контроль доступа.'),('Допуск и лицензии','ИБ проверяет применимость требований и условия использования.')]):
 y=205+i*116;text(a,78,y,360,28,b=True);text(b,475,y,720,27,MUTED);rect(78,y+88,1120,1,LINE)
foot('Готовность к production и соответствие законодательству отдельно не подтверждены.')

start('Следующий этап: пилот на реальном проекте','Критерии успеха задаёт команда',notes='Последовательность:одинреальныйJavaпроект,изоляцияисполнения,подтверждениедоступовисборсопоставимыхданных. Далееизмерятьвремяразбора,открытыеподтверждённыепроблемы,долюразобранныхсигналов,повторныйтруд,полнотупроверок. Целевыезначениянужноутвердитьпослебазовогозамера. KZконтролисогласоватьсответственнымИБ,точныепунктыидоказательства. CISOAssistantможнопроверитьпозжеотдельнымконтуромGRC,сейчаснеинтегрирован. AIнечастьтекущейреализации.',sources='docs/04-limitations-and-roadmap.md; docs/05-runbook.md; controls/controls_kz.json')
cols([('01 / Пилот','Реальный Java-проект\nРазбор с разработчиком\nИзмерение времени и шума'),('02 / Эксплуатация','Изолированные Runner\nРасписание и мониторинг\nПроверка восстановления'),('03 / Управление','Согласованные KZ-контроли\nДоказательства для аудита\nОценка потребности в GRC')],215)
rect(78,503,1120,76,LIGHT);text('Результат: важные сигналы доходят до решения и повторной проверки.',100,523,1070,26,b=True)

start('Приложение: полная модель сущностей','Схема из документации проекта. Для детального просмотра увеличьте изображение.',notes='ПодробнаясуществующаядиаграммапоказываетразныеединицыгруппировкиSAST,SCAиSecrets. ПолноразмерныйPNGиSVGнаходятсяdocs/image/securecode-entity-hierarchy. Основноепояснениеиерархиина слайде9, примерSCAнаслайде10. ВHTMLизображениеможнооткрытьвновойвкладкедляувеличения.',sources='docs/image/securecode-entity-hierarchy.png; docs/image/securecode-entity-hierarchy.svg')
p=ROOT/'docs/image/securecode-entity-hierarchy.png'; im=Image.open(p); scale=min(1120/im.width,470/im.height); ww,hh=im.width*scale,im.height*scale;image(p,(1280-ww)/2,175,ww,hh)

# Readable speaker notes for the detailed workflow slides.
slides[13]['notes']='Расписание использует штатный GitLab Pipeline Schedules и часовой пояс Asia/Almaty. В новом демонстрационном проекте активного расписания нет, старое расписание выключено. Ночная full-проверка нужна даже без нового push: база CVE меняется. Для рабочего внедрения нужны очередь, лимиты ресурсов и таймауты. Повторять следует технические сбои. Устаревший запуск не должен перезаписывать более новый результат. Неполная проверка не обнуляет очередь и не доказывает исправление.'
slides[14]['notes']='Исправление правила меняет качество обнаружения. Сохранение решения сокращает повторный ручной разбор. Это разные механизмы уменьшения шума. Каждой поправке нужны опасные и безопасные контрпримеры, учёт пропусков и проверка на других проектах. Исключения по именам переменных или проектам не дают универсального улучшения. Нулевой FP на маленьком целевом наборе не отменяет FP на полном OWASP Benchmark. Новые локальные поправки не прошли повторное полное измерение benchmark.'
slides[15]['notes']='Сканеры сохраняют ложные сигналы и пропуски. В закреплённом профиле нет полного межфайлового анализа. Сведения о зависимостях могут быть неполными. Бизнес-логику и модель прав нужно проверять с командой. Локальный shell-runner предназначен для доверенного стенда. Для недоверенных MR нужна изоляция исполнения. До production нужны резервное копирование, проверка восстановления, контроль доступа и мониторинг. Community-правила имеют отдельные условия SRL. Матрица KZ-контролей остаётся черновиком и не является сертификатом соответствия.'
slides[16]['notes']='Первый этап — один настоящий Java-проект и разбор с разработчиком. Затем следует измерять время анализа, число подтверждённых проблем, полноту проверок и объём повторной работы. Целевые значения команда утверждает после базового замера. Второй этап — изолированные Runner, расписание, мониторинг и восстановление. KZ-контроли нужно согласовать с ответственным ИБ с точными пунктами и доказательствами. CISO Assistant можно исследовать позже как отдельный контур GRC, сейчас он не интегрирован. AI не входит в текущую реализацию.'
slides[17]['notes']='Полная существующая диаграмма показывает разные единицы группировки SAST, SCA и Secrets. Полноразмерные PNG и SVG лежат в docs/image/securecode-entity-hierarchy. Основное объяснение иерархии находится на слайде 9, пример SCA — на слайде 10. Этот слайд служит приложением, мелкий текст не требуется читать во время основного доклада.'
exec((Path(__file__).parent/'visual_refresh.py').read_text())
exec((Path(__file__).parent/'project_story.py').read_text())
exec((Path(__file__).parent/'editorial_refresh.py').read_text())
exec((Path(__file__).parent/'company_focus.py').read_text())
exec((Path(__file__).parent/'closing.py').read_text())
exec((Path(__file__).parent/'hierarchy_refresh.py').read_text())
exec((Path(__file__).parent/'navigation_refresh.py').read_text())

# Validate factual fixture before writing artifacts.
v=json.loads((ROOT/'reports/controlled-demo/demo-verification.json').read_text());assert v['status']=='passed' and len(v['checks'])==26 and all(x['passed'] for x in v['checks']);assert v['known_gaps'][0]['detected'] is False
# HTML/SVG + raster proof renders from the same geometry.
pngs=[]; svgs=[]
for idx,sl in enumerate(slides,1):
 im=Image.new('RGB',(W*2,H*2),'white');d=ImageDraw.Draw(im);svg=[f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 {W} {H}"><rect width="1280" height="720" fill="white"/>']
 for op in sl['ops']:
  x,y,w,h=[op[k] for k in ['x','y','w','h']];c='#'+op.get('c',NAVY)
  if op['kind']=='text':
   for j,line in enumerate(op['text'].split('\n')):
    yy=y+j*op['s']*1.25;d.text((x*2,yy*2),line,font=font(op['s']*2,op['b']),fill=c,anchor='lt');svg.append(f'<text x="{x}" y="{yy+op["s"]*.92}" font-family="Arial,sans-serif" font-size="{op["s"]}" font-weight="{700 if op["b"] else 400}" fill="{c}">{html.escape(line)}</text>')
  elif op['kind']=='rect':d.rectangle((x*2,y*2,(x+w)*2,(y+h)*2),fill=c);svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{c}"/>')
  elif op['kind']=='circle':
   d.ellipse((x*2,y*2,(x+w)*2,(y+h)*2),fill=c);svg.append(f'<ellipse cx="{x+w/2}" cy="{y+h/2}" rx="{w/2}" ry="{h/2}" fill="{c}"/>')
  elif op['kind']=='triangle':
   pts=[(x,y),(x+w,y+h/2),(x,y+h)];d.polygon([(a*2,b*2) for a,b in pts],fill=c);svg.append(f'<polygon points="'+ ' '.join(f'{a},{b}' for a,b in pts)+f'" fill="{c}"/>')
  else:
   asset=Image.open(op['path']).convert('RGBA');asset.thumbnail((round(w*2),round(h*2)));im.paste(asset,(round(x*2),round(y*2)),asset);encoded=base64.b64encode(Path(op['path']).read_bytes()).decode();svg.append(f'<image x="{x}" y="{y}" width="{w}" height="{h}" xlink:href="data:image/png;base64,{encoded}"/>')
 svg.append('</svg>');svgs.append(''.join(svg));im.save(BUILD/f'slide-{idx:02d}.png');pngs.append(im)
html_body=''.join(f'<section class="slide" id="s{i+1}" aria-label="{html.escape(s["title"])}">{svgs[i]}</section>' for i,s in enumerate(slides))
(OUT/'AFM_SecureCode_defense.html').write_text('''<!doctype html><html lang="ru"><meta charset="utf-8"><title>AFM SecureCode</title><style>*{box-sizing:border-box}body{margin:0;background:#152640;font-family:Arial}.slide{display:none;max-width:1400px;margin:auto;background:white}.slide.active{display:block}svg{display:block;width:100%;height:auto}nav{display:flex;justify-content:center;gap:24px;padding:18px;color:white}button{padding:10px 22px;border:0;border-radius:4px;background:#2563eb;color:white;font-size:16px}a{color:#b4cfff}@media print{body{background:white}.slide{display:block;page-break-after:always;width:100%;max-width:none}nav{display:none}@page{size:landscape;margin:0}}</style>'''+html_body+'''<nav><button onclick="go(-1)">Назад</button><span id="counter"></span><button onclick="go(1)">Далее</button><button onclick="document.documentElement.requestFullscreen?.()">Полный экран</button></nav><script>let n=0;const ss=[...document.querySelectorAll('.slide')];function show(){ss.forEach((s,i)=>s.classList.toggle('active',i===n));document.getElementById('counter').textContent=(n+1)+' / '+ss.length;location.hash='s'+(n+1)}function go(d){n=Math.max(0,Math.min(ss.length-1,n+d));show()}let m=location.hash.match(/s(\d+)/);if(m)n=Math.min(ss.length-1,Number(m[1])-1);document.addEventListener('keydown',e=>{if(['ArrowRight','PageDown',' '].includes(e.key)){e.preventDefault();go(1)}if(['ArrowLeft','PageUp'].includes(e.key)){e.preventDefault();go(-1)}if(e.key==='Home'){n=0;show()}if(e.key==='End'){n=ss.length-1;show()}});show()</script></html>''')
pngs[0].save(OUT/'AFM_SecureCode_defense.pdf','PDF',save_all=True,append_images=pngs[1:],resolution=144)
(OUT/'slides.json').write_text(json.dumps(slides,ensure_ascii=False,indent=2))
(OUT/'speaker-notes.md').write_text('# Текст выступления\n\nОбновлено 23 ноября 2026. 18 слайдов обо всём проекте, около 10–12 минут.\n\n'+'\n\n'.join(f'## {i}. {s["title"]}\n\n{s["notes"]}\n\nИсточники: {s["sources"]}' for i,s in enumerate(slides,1)))
# Reuse established, dependency-free OOXML package scaffolding. Actual slide elements stay editable.
base=(Path(__file__).parent/'pptx_base.py').read_text().replace('range(1,19)', 'range(1,len(SLIDES)+1)');prefix=base.split('for i,s in enumerate(SLIDES,1):')[0];prefix=prefix.replace("ROOT=Path(__file__).resolve().parents[2]", "ROOT=Path(__file__).resolve().parents[3]");env={'__file__':str(Path(__file__).parent/'pptx_base.py')};exec(prefix,env)
put=env['put'];textbox=env['textbox'];U=env['U'];E=env['E'];NS=env['NS'];group=env['group'];OVR=env['OVR'];rels=env['rels'];files=env['files']
for i,sl in enumerate(slides,1):
 content=group();links=[('rId1','slideLayout','../slideLayouts/slideLayout1.xml'),('rId2','notesSlide',f'../notesSlides/notesSlide{i}.xml')]
 for j,op in enumerate(sl['ops'],2):
  x,y,w,h=[op[k] for k in ['x','y','w','h']]
  if op['kind']=='text':content+=textbox(j,'Text',op['text'],x,y,w,h,op['s'],op['c'],op['b'])
  elif op['kind'] in ['rect','triangle','circle']:
   geom='rtTriangle' if op['kind']=='triangle' else 'ellipse' if op['kind']=='circle' else 'rect'
   content+=f'<p:sp><p:nvSpPr><p:cNvPr id="{j}" name="Shape"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="{U(x)}" y="{U(y)}"/><a:ext cx="{U(w)}" cy="{U(h)}"/></a:xfrm><a:prstGeom prst="{geom}"><a:avLst/></a:prstGeom><a:solidFill><a:srgbClr val="{op["c"]}"/></a:solidFill><a:ln><a:noFill/></a:ln></p:spPr></p:sp>'
  else:
   rid=f'rId{j+100}';name=f'asset-{i}-{j}.png';files['ppt/media/'+name]=Path(op['path']).read_bytes();links.append((rid,'image','../media/'+name));content+=f'<p:pic><p:nvPicPr><p:cNvPr id="{j}" name="Diagram"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr><a:xfrm><a:off x="{U(x)}" y="{U(y)}"/><a:ext cx="{U(w)}" cy="{U(h)}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>'
 put(f'ppt/slides/slide{i}.xml',f'<p:sld {NS}><p:cSld name="{E(sl["title"])}"><p:bg><p:bgPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill><a:effectLst/></p:bgPr></p:bg><p:spTree>{content}</p:spTree></p:cSld>{OVR}</p:sld>');put(f'ppt/slides/_rels/slide{i}.xml.rels',rels(links))
 put(f'ppt/notesSlides/notesSlide{i}.xml',f'<p:notes {NS}><p:cSld><p:spTree>{group()}{textbox(2,"Notes",sl["notes"]+" Источники: "+sl["sources"],40,80,640,900,16,placeholder=True)}</p:spTree></p:cSld>{OVR}</p:notes>');put(f'ppt/notesSlides/_rels/notesSlide{i}.xml.rels',rels([('rId1','notesMaster','../notesMasters/notesMaster1.xml'),('rId2','slide',f'../slides/slide{i}.xml')]))
tail=base.split("files['ppt/media/emblem.png']=",1)[1];tail="files['ppt/media/emblem.png']="+tail;tail=tail[:tail.index("print('PPTX:")];exec(tail,env)
# Proof sheets and machine-readable validation.
for batch in range(3):
 m=Image.new('RGB',(1536,1296),'#d9e1ed')
 for j in range(6):
  if batch*6+j>=len(pngs):break
  p=pngs[batch*6+j].copy();p.thumbnail((768,432));m.paste(p,((j%2)*768,(j//2)*432))
 m.save(BUILD/f'montage-{batch+1}.png')
(BUILD/'validation.json').write_text(json.dumps({'slides':len(slides),'notes':len(slides),'source_geometry_checked':True,'ooxml_xml_and_relationships_checked':True,'fixture_expectations':len(v['checks']),'render_method':'Pillow proof + native Quick Look check separately','pdf':f'Raster export at 144 dpi, {len(slides)} pages'},indent=2))
print(f'Created {len(slides)} slides: PPTX, PDF, HTML and notes')
