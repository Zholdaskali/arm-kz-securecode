"""Visual layouts. Executed by build.py with the shared drawing primitives."""
old=list(slides)
def reset(i,title=None,sub=''):
 global ops
 sl=old[i];ops=[];sl['ops']=ops
 if title:sl['title']=title
 text(sl['title'],76,60,1128,45,b=True)
 if sub:text(sub,78,127,1120,20,MUTED)
 text(f'{i+1:02d}',1160,675,44,16,MUTED)
 return sl

def stroke(x,y,w=1120):rect(x,y,w,2,LINE)
def big(n,label,x,y,c=BLUE,w=330):text(n,x,y,w,85,c,True);text(label,x,y+112,w,25,MUTED)
# Cover uses a single statement and a quiet diagram motif.
reset(0);ops.clear();rect(0,0,1280,720,NAVY);image(ROOT/'infra/defectdojo/ui/brand/kazakhstan-emblem.png',78,68,75,75)
text('AFM SecureCode',78,210,1120,76,WHITE,True);text('Проверка кода.\nПонятный разбор рисков.',82,338,1100,45,WHITE)
text('GitLab CI / OpenGrep / Trivy / Gitleaks / DefectDojo',82,531,1110,23,'B9C8DE');text('Пилот / 23 ноября 2026',82,643,900,19,'8CA4C5')
reset(1,'Проблема: важное теряется в повторах','Схематический пример потока сигналов, не измерение')
for row in range(5):
 for col in range(13):
  rect(82+col*38,220+row*48,20,20,RED if (row,col)==(2,7) else 'DCE4EF')
text('Один риск',700,221,450,54,RED,True);text('среди повторов\nразных запусков',703,299,460,33,MUTED)
text('Нужны версия кода, приоритет и история решения.',82,542,1120,30,b=True)
reset(2,'Решение: от изменения к решению')
for i,(n,a,b) in enumerate([('01','Проверить','Коммит и три сканера'),('02','Объяснить','Место, правило, контекст'),('03','Решить','Ответственный и статус')]):
 x=78+i*385;text(n,x,220,340,72,BLUE,True);text(a,x,333,340,37,b=True);text(b,x,395,340,25,MUTED)
 if i<2:connector(x+275,268,65)
foot('Отчёт помогает специалисту принять решение. Экономия времени команды пока не измерена.')
reset(3,'Три слоя проверки')
for i,(label,tool,details,c) in enumerate([('Код','OpenGrep','SQL / команды / пути / XML',BLUE),('Компоненты','Trivy','Версия компонента + CVE',TEAL),('Секреты','Gitleaks','Ключи API и токены',GOLD)]):
 y=204+i*110;rect(78,y,9,78,c);text(label,112,y,300,35,b=True);text(tool,440,y,270,31,c,True);text(details,765,y+7,440,23,MUTED)
foot('Бизнес-логика и права пользователей требуют отдельного ревью.')
reset(6,'Меньше шума. Больше обнаружений.','Исторический OWASP Benchmark Java / одинаковые правила / 2 740 случаев')
# Three aligned small-multiple charts, directly labelled, no decorative metrics.
for k,(title,values,maximum,unit) in enumerate([('Ложные сигналы',[549,511,307],600,''),('Опасные найденные',[1248,1275,1296],1415,''),('Время запуска',[112.49,28.50,33.67],120,' с')]):
 x=78+k*384;text(title,x,210,346,27,b=True)
 for j,(name,val) in enumerate(zip(['Semgrep CE','OpenGrep','Intrafile'],values)):
  y=283+j*92;text(name,x,y,310,19,MUTED);width=val/maximum*258;rect(x,y+32,width,18,BLUE if j==2 else 'C8D4E5');num=(str(val) if not unit else f'{val:.2f}'.replace('.',','))+unit;text(num,x+width+9,y+26,90,20,b=True)
foot('Intrafile: 119 опасных случаев пропущены. Время одного запуска не является SLA.')
reset(7,'MR и основная ветка: разная глубина')
text('MR',78,213,470,74,BLUE,True);text('main',702,213,470,74,TEAL,True)
text('OpenGrep + Gitleaks',80,326,510,30);text('OpenGrep + Gitleaks + Trivy',704,326,500,29)
text('Быстрая обратная связь',80,394,510,25,MUTED);text('Полный отчёт в Dojo',704,394,490,25,MUTED)
rect(630,213,2,257,LINE);foot('Текущий стенд: report-режим. Автоматический запрет merge не подключён.')
reset(8,'Каждый сигнал сохраняет свой контекст')
for i,(a,b) in enumerate([('Проект','Приложение'),('Коммит','Версия кода'),('Запуск','Профиль и время'),('Сигнал','Правило и место')]):
 x=78+i*284;text(f'{i+1:02d}',x,214,250,57,BLUE,True);text(a,x,302,250,30,b=True);text(b,x,355,250,22,MUTED)
 if i<3:connector(x+217,250,46)
stroke(78,431);text('Карточка случая',78,487,350,32,b=True);text('Решение',520,487,300,32,b=True);text('Отчёт лида',904,487,300,32,b=True);connector(385,510,98);connector(758,510,100)
foot('Категория объединяет навигацию. Решение относится к конкретному случаю.')
reset(9,'80 CVE. 8 компонентов. Один понятный обзор.','Текущий демонстрационный проект')
# 80-unit waffle, 59 Jackson cells, 21 other components.
for r in range(8):
 for c in range(10):rect(80+c*37,220+r*33,25,22,BLUE if r*10+c<59 else 'C9D5E6')
big('8','карточек компонентов',700,221,TEAL,460);text('59 CVE: Jackson Databind',700,433,490,27,b=True);text('21 CVE: остальные компоненты',700,479,490,24,MUTED)
foot('Каждая клетка — запись CVE. Решения сохраняются по отдельным CVE и местам.')
reset(10,'Одна категория. Четыре независимых случая.','Пример решений, а не статусы текущей демонстрации')
text('SQL-инъекции',78,214,1120,46,b=True)
for i,(name,status,color) in enumerate([('CustomerSearch','Подтверждён',RED),('OrderLookup','Ложный сигнал',TEAL),('InvoiceExport','На разбор',GOLD),('AuditSearch','На разбор',GOLD)]):
 x=78+i*284;rect(x,333,248,5,color);text(name,x,369,248,24,b=True);text(status,x,425,248,24,color)
foot('Безопасность одного фрагмента не распространяется на другой фрагмент.')
reset(11,'Три вопроса к отчётности')
for i,(q,a) in enumerate([('Что требует внимания?','Текущие открытые случаи'),('Что именно проверили?','SHA, профиль и полнота'),('Что решили?','Статус и обоснование')]):
 y=216+i*118;text(q,78,y,630,33,b=True);text(a,760,y+5,440,25,MUTED);stroke(78,y+78)
reset(12,'Демонстрация: что нашли и что пропустили','Pipeline #39 / commit 17f8b0a / сохранённые результаты')
for i,(n,label,color) in enumerate([('10','SAST-сигналов',BLUE),('80','CVE-записей',TEAL),('7','сигналов секретов',GOLD)]):big(n,label,78+i*385,220,color)
stroke(78,439);text('26 / 26',78,484,400,56,b=True);text('обязательных ожиданий',80,555,520,23,MUTED)
text('1 известный пропуск',680,491,520,31,RED,True);text('java.io.ObjectInputStream',683,547,510,24,MUTED)
reset(13,'Ночью: полный снимок и свежая база CVE','Предложение. В текущем демо расписание выключено.')
for i,(time,label,detail) in enumerate([('03:00','Расписание','GitLab Schedules / UTC+5'),('SHA','Full по main','Три сканера параллельно'),('Отчёт','Разбор изменений','Полнота и новые сигналы')]):
 x=78+i*385;rect(x,322,350,3,LINE);rect(x,313,18,18,BLUE);text(time,x,213,350,53,BLUE,True);text(label,x,371,350,30,b=True);text(detail,x,427,350,22,MUTED)
foot('Лимиты ресурсов, таймауты и обработка сбоев обязательны для рабочего расписания.')
reset(14,'Шум уменьшаем двумя способами')
text('Качество правил',78,223,520,39,b=True);text('Повторная работа',708,223,490,39,b=True)
text('Опасные и безопасные примеры',80,314,500,25,MUTED);text('Решение по конкретному случаю',710,314,490,25,MUTED)
for j,(a,b) in enumerate([('Поправка','Контекст'),('Регрессии','Решение'),('Сравнение','Проверка повтора')]):
 y=395+j*57;text(a,80,y,490,26);text(b,710,y,490,26);rect(78,y+39,465,1,LINE);rect(708,y+39,465,1,LINE)
foot('Сохранение решения сокращает ручную работу. Само по себе оно не улучшает точность движка.')
reset(15,'Что ещё нужно до production')
for i,(n,a,b,c) in enumerate([('01','Качество','FP и FN остаются',RED),('02','Эксплуатация','Изоляция Runner и восстановление',GOLD),('03','Допуск','ИБ-контроли и лицензии',TEAL)]):
 y=205+i*119;text(n,78,y,100,49,c,True);text(a,245,y+2,400,34,b=True);text(b,690,y+10,510,25,MUTED)
foot('Текущий результат — вспомогательный пилот. Сертификация соответствия не заявляется.')
reset(16,'Следующий этап: реальный проект')
text('Пилот',78,220,1120,83,BLUE,True);text('Время разбора',78,379,340,28,b=True);text('Подтверждённые риски',465,379,360,28,b=True);text('Повторная работа',900,379,300,28,b=True)
text('Базовый замер и согласованные критерии команды',80,476,1110,32,MUTED)
foot('Дальше: изолированные Runner, ночное расписание и согласование KZ-контролей.')
slides=old
