"""Editorial/Swiss-inspired compositions. Original shapes; no borrowed template assets."""
PAPER='F5F4EF';INK='171D26';COBALT='244BE8';SOFT='DFE2E1';LIME='CEF17D';GREY='78818C'
NAVY=INK;BLUE=COBALT;MUTED='5B6571'
def circle(x,y,d,c):ops.append(dict(kind='circle',x=x,y=y,w=d,h=d,c=c))
def line(x,y,w,c=SOFT,h=1):rect(x,y,w,h,c)
def small(t,x,y,w=1000,c=MUTED):text(t,x,y,w,19,c)
def headline(t,x=64,y=150,w=1120,s=62,c=INK):text(t,x,y,w,s,c,True)
def page(i,section,dark=False):
 global ops
 ops=[];slides[i]['ops']=ops;bg=INK if dark else PAPER;fg=PAPER if dark else INK;rect(0,0,1280,720,bg)
 rect(64,48,9,9,COBALT if not dark else LIME);small('AFM SecureCode',91,43,330,fg);small(section,817,43,300,fg);small(f'{i+1:02d} / 18',1130,43,95,fg)
 return bg,fg

def footnote(t,dark=False):small(t,64,650,1152,'A9B2BD' if dark else MUTED)
def ring(x,y,d,thick,c,bg):circle(x,y,d,c);circle(x+thick,y+thick,d-2*thick,bg)
# 1 — typographic poster, not a slide title followed by a paragraph.
page(0,'ПРОЕКТ',True);text('AFM',62,151,660,115,PAPER,True);text('SecureCode',62,284,1000,116,PAPER,True)
line(68,466,540,'4A515A');text('Проверка приложений\nв GitLab CI/CD',68,504,650,34,PAPER)
ring(955,149,240,44,COBALT,INK);circle(1087,350,72,LIME)
small('Пилотная версия / 23 ноября 2026',68,655,1020,'A9B2BD');image(ROOT/'infra/defectdojo/ui/brand/kazakhstan-emblem.png',1132,611,54,54)
# 2 — conceptual image of noise and the isolated important signal.
page(1,'ПРОБЛЕМА');headline('Проверки есть.\nКонтекст теряется.',w=670,s=69)
small('Разные отчёты. Повторы. Неясные приоритеты.',68,390,650)
for r in range(9):
 for c in range(9):circle(838+c*32,169+r*32,12,COBALT if (r,c)==(4,4) else 'CDD1D1')
ring(938,269,68,2,COBALT,PAPER);circle(966,297,12,COBALT)
text('Важный риск должен\nдоходить до решения.',68,503,690,33,INK,True)
footnote('Справа — схема шума, а не измеренная статистика.')
# 3 — left statement, right graduated process, no cards.
page(2,'ЦЕЛЬ');headline('Изменение кода.\nПроверка.\nРешение.',w=700,s=68)
for j,(a,b) in enumerate([('До main','Обратная связь в MR'),('После push','Полный отчёт и история'),('При разборе','Ответственный и статус')]):
 y=194+j*130;line(824,y-20,380);text(a,824,y,380,31,INK,True);small(b,824,y+51,380)
footnote('Для разработчика — объяснение. Для тимлида — очередь. Для ИБ — доказательства.')
# 4 — dark coverage spread with three overlapping rings as a visual relationship.
page(3,'ПОКРЫТИЕ',True);headline('Три слоя\nпроверки.',w=560,s=75,c=PAPER)
for j,(a,b) in enumerate([('Код','OpenGrep'),('Компоненты','Trivy'),('Секреты','Gitleaks')]):
 y=404+j*58;text(a,68,y,280,26,PAPER,True);text(b,350,y,250,25,'A9B2BD')
for x,y,c in [(760,176,COBALT),(939,306,'5169A5'),(760,433,LIME)]:ring(x,y,240,20,c,INK)
footnote('SQL, команды, пути и XML / известные CVE / ключи API и токены',True)
# 5 — actual architecture, clear two-zone horizontal flow.
page(4,'АРХИТЕКТУРА');headline('Код остаётся\nв инфраструктуре.',w=1050,s=66)
line(68,368,1140,'B5BBC3',2)
for j,(a,b) in enumerate([('GitLab','Коммит и SHA'),('Runner','SecureCode CLI'),('Сканеры','Параллельный запуск'),('Dojo','API, UI и PostgreSQL')]):
 x=68+j*291;circle(x,358,22,COBALT);text(a,x,414,265,34,INK,True);small(b,x,471,265)
rect(68,550,550,53,SOFT);small('JSON / Markdown / сведения о полноте',89,565,510,INK)
footnote('Сканирование выполняет Runner. Dojo отдельно хранит результаты и решения.')
# 6 — tool selection as big abbreviated marks and small rationale.
page(5,'ИНСТРУМЕНТЫ');headline('Готовые движки.\nСвой рабочий процесс.',s=62)
for j,(a,b,c) in enumerate([('OG','OpenGrep','Исходники без сборки'),('TV','Trivy','База известных CVE'),('GL','Gitleaks','Детекторы секретов'),('DD','DefectDojo','История и разбор')]):
 x=68+j*293;text(a,x,379,260,64,COBALT,True);text(b,x,480,270,27,INK,True);small(c,x,529,270)
footnote('Java, Python, JS/TS / SpotBugs + FindSecBugs — опционально по готовому байткоду.')
# 7 — split field, a scope distinction visible at a glance.
page(6,'GITLAB CI');rect(648,100,632,620,COBALT)
text('MR',68,163,480,124,INK,True);text('main',710,163,490,124,PAPER,True)
text('Быстрая\nпроверка',73,360,470,43,INK,True);text('Полная\nпроверка',715,360,470,43,PAPER,True)
small('OpenGrep + Gitleaks',74,503,495);small('OpenGrep + Gitleaks + Trivy',716,503,480,PAPER)
small('Артефакты CI',74,548,480);small('Публикация в Dojo',716,548,480,PAPER)
text('Сейчас report-режим.\nЗапрет merge не подключён.',68,625,520,20,INK)
# 8 — scheduler: circular clock glyph + timeline.
page(7,'РАСПИСАНИЕ',True);text('03:00',65,147,780,143,PAPER,True);small('Пример времени / UTC+5',73,331,650,'A9B2BD')
ring(976,171,178,3,'6E7D93',INK);rect(1063,196,3,68,LIME);rect(1063,260,48,3,LIME)
for j,(a,b) in enumerate([('main / SHA','Полный снимок'),('Параллельно','SAST, SCA, Secrets'),('Новый запуск','Импорт и сводка')]):
 x=73+j*385;line(x,436,341,'58616E',2);circle(x,429,14,LIME);text(a,x,478,340,30,PAPER,True);small(b,x,532,340,'A9B2BD')
footnote('Предложенная структура. В текущем демо расписание выключено.',True)
# 9 — own contribution, editorial black on lime field with 2×2 flat divisions.
page(8,'СОБСТВЕННАЯ РАЗРАБОТКА');rect(0,107,457,613,COBALT);text('Свой\nвклад.',63,180,360,76,PAPER,True)
for j,(a,b) in enumerate([('Оркестрация','Профили и параллельный запуск'),('Доказательства','Нормализация и покрытие'),('Управление','Интеграция и решения в Dojo'),('Регрессии','Проверки изменений правил')]):
 x=520+(j%2)*360;y=205+(j//2)*220;line(x,y-20,300);text(a,x,y,300,29,INK,True);text(b,x,y+66,300,24,MUTED)
# 10 — chart and hero reduction with a valid denominator; chart zero baseline.
page(9,'ИЗМЕРЕНИЯ');headline('Меньше ложных\nсигналов.',w=720,s=70)
text('−44%',841,179,360,105,COBALT,True);small('549 → 307 на этом наборе',847,318,350)
for j,(a,n) in enumerate([('Semgrep CE',549),('OpenGrep',511),('OpenGrep intrafile',307)]):
 y=406+j*65;small(a,68,y,260,INK);rect(345,y,n*.95,25,COBALT if j==2 else 'BFC6CB');text(str(n),365+n*.95,y-4,110,27,INK,True)
footnote('OWASP Java / 2 740 случаев / одинаковые правила. Intrafile: 1 296 TP и 119 FN. Исторический baseline.')
slides[9]['notes']+=' Снижение FP составляет (549−307)/549 = 44,08%. График имеет нулевое начало. Время Semgrep 112,49 с, OpenGrep default 28,50 с, intrafile 33,67 с. Это единичные измерения.'
# 11 — research spread, five separate labelled datasets rather than text list.
page(10,'ПРОВЕРКА КАЧЕСТВА');text('5',62,129,400,203,COBALT,True);text('независимых\nJava-наборов',320,181,760,64,INK,True)
for j,name in enumerate(['OWASP Benchmark','Juliet','WebGoat','WrongSecrets','Java Goof']):
 x=68+j*232;line(x,421,200,INK,2);text(name,x,453,204,27,INK,True)
small('7 244 Java-файла в сохранённой оценке',68,573,1120)
footnote('TP / FP / FN / TN считаем только при наличии разметки. Сырые сигналы не доказывают уязвимость.')
# 12 — two complementary noise-control loops, not the same three-column layout.
page(11,'УМЕНЬШЕНИЕ ШУМА',True);headline('Точность правил.\nПамять решений.',s=70,c=PAPER)
ring(816,160,280,28,COBALT,INK);ring(963,324,230,23,LIME,INK)
text('Сканер',68,414,600,35,PAPER,True);small('Опасные и безопасные регрессии',70,469,650,'A9B2BD');text('Человек',68,529,600,35,PAPER,True);small('Решение по конкретному случаю',70,584,650,'A9B2BD')
# 13 — provenance hierarchy as an L shaped genealogy, shared case link explicit.
page(12,'МОДЕЛЬ ДАННЫХ');headline('Версия. Запуск.\nНаблюдение. Решение.',s=64)
for j,(a,b) in enumerate([('Проект','Приложение'),('Коммит','SHA и автор'),('Запуск','Время и профиль'),('Сигнал','Правило и место')]):
 x=68+j*292;line(x,390,260,INK,2);text(a,x,417,265,32,INK,True);small(b,x,470,265)
rect(1066,510,2,60,COBALT);rect(624,567,444,2,COBALT);circle(612,557,22,COBALT)
text('Карточка случая + решение',68,553,520,30,COBALT,True)
footnote('Наблюдения разных запусков могут ссылаться на один сопоставимый случай.')
# 14 — an actual 80-unit chart explains hierarchy benefit.
page(13,'ОТЧЁТНОСТЬ');headline('80 CVE.\n8 компонентов.',w=660,s=77)
for r in range(8):
 for c in range(10):rect(831+c*31,189+r*31,19,19,COBALT if r*10+c<59 else 'C4CBD0')
small('59 CVE: Jackson Databind',832,484,370,INK);small('21: остальные компоненты',832,522,370)
text('Обзор по проекту.\nРешение по отдельному случаю.',72,475,660,32,INK,True)
footnote('Карточка объединяет навигацию. Отчёт лида сохраняет контекст, статус и обоснование.')
# 15 — compliance: obvious draft status; no legal promise.
page(14,'KZ COMPLIANCE',True);text('Доказательства\nдля оценки ИБ.',65,167,1080,79,PAPER,True)
rect(72,413,191,51,LIME);text('DRAFT',91,422,160,28,INK,True)
for j,(a,b) in enumerate([('CLI','Технический отчёт'),('Матрица','Применимость требований'),('Специалист ИБ','Проверка и утверждение')]):
 x=72+j*385;text(a,x,515,340,29,PAPER,True);small(b,x,564,340,'A9B2BD')
footnote('Нормативные пункты не утверждены. Соответствие всем законам РК не подтверждается автоматически.',True)
# 16 — demo is one slide, zero implication that this is production accuracy.
page(15,'ДЕМОНСТРАЦИЯ');headline('Проверка\nвоспроизводится.',w=1000,s=71)
for j,(n,label) in enumerate([('10','SAST-сигналов'),('80','CVE-записей'),('7','сигналов секретов')]):
 x=68+j*385;text(n,x,386,340,98,COBALT,True);text(label,x,516,340,27,INK)
footnote('Pipeline #39 / 26 ожиданий выполнены / известный пропуск: java.io.ObjectInputStream')
# 17 — restraint, vertical priority ledger.
page(16,'ОГРАНИЧЕНИЯ');headline('До production\nнужен следующий этап.',s=64)
for j,(a,b) in enumerate([('Качество','Ложные сигналы и пропуски'),('Эксплуатация','Изоляция Runner и восстановление'),('Допуск','Применимость требований и лицензии')]):
 y=402+j*66;line(68,y-13,1140);text(a,68,y,360,29,INK,True);text(b,515,y+3,700,25,MUTED)
footnote('Текущий статус: вспомогательный инженерный пилот.')
# 18 — decisive ending, not another list of features.
page(17,'СЛЕДУЮЩИЙ ЭТАП',True);text('Пилот на\nреальном проекте.',65,158,1135,85,PAPER,True)
line(72,432,1130,'495361');small('ИЗМЕРЯЕМ',73,470,1100,'A9B2BD')
for j,t in enumerate(['Время разбора','Подтверждённые риски','Повторную работу']):text(t,72+j*385,529,350,30,PAPER,True)
small('AFM SecureCode / автоматизация проверки и управляемый разбор',73,655,1120,'A9B2BD')
visible_titles=['AFM SecureCode','Проверки есть. Контекст теряется.','Изменение кода. Проверка. Решение.','Три слоя проверки.','Код остаётся в инфраструктуре.','Готовые движки. Свой рабочий процесс.','MR','03:00','Свой вклад.','Меньше ложных сигналов.','независимых Java-наборов','Точность правил. Память решений.','Версия. Запуск. Наблюдение. Решение.','80 CVE. 8 компонентов.','Доказательства для оценки ИБ.','Проверка воспроизводится.','До production нужен следующий этап.','Пилот на реальном проекте.']
for s,t in zip(slides,visible_titles):s['title']=t
