"""User navigation hierarchy, before the separate case/observation model."""
new=dict(title='От проекта до конкретного сигнала.',notes='Это схема пользовательской навигации. Сначала выбираем приложение. Внутри открываем проверенный коммит: сообщение, SHA и автора Git. У коммита может быть несколько запусков — ручной, после push или по расписанию. Каждый запуск имеет своё время, профиль, инициатора и техническую полноту. Внутри запуска смотрим отдельные отчёты OpenGrep, Trivy и Gitleaks, а затем конкретное место или компонент. Не каждый запуск обязан включать все инструменты: в fast MR SCA пропускается. Отчёты MR остаются в GitLab, Dojo показывает опубликованные результаты. Схема иллюстрирует понятный маршрут по сущностям, а не утверждает, что UI фиксирует каждую неуспешную попытку CI. Следующий слайд объясняет другую ось: карточка категории, постоянный случай и наблюдения разных запусков. Отчёт запуска сохраняет исторические результаты, а текущая карточка хранит решение. Иллюстративные подписи коммита и запусков не являются новыми измерениями.',sources='docs/03-capabilities-and-architecture.md; infra/defectdojo/ui/securecode_ui/views.py; infra/defectdojo/ui/securecode_ui/urls.py',ops=[],table=None,lines=[],refs=[])
slides.insert(12,new)
page(12,'ПОНЯТНАЯ НАВИГАЦИЯ')
headline('От проекта\nдо конкретного сигнала.',y=110,s=60)
# Tree backbone, each indentation communicates containment.
rect(90,350,2,52,'B5BEC6');line(90,401,38,'B5BEC6',2)
rect(150,433,2,51,'B5BEC6');line(150,483,38,'B5BEC6',2)
rect(68,286,454,64,INK);text('Проект / приложение',89,302,412,28,PAPER,True)
rect(128,369,394,64,SOFT);text('Коммит / версия кода',148,386,352,26,INK,True)
rect(188,452,334,64,COBALT);text('Запуск проверки',208,469,292,26,PAPER,True)
# Explicit note that one version can have multiple runs.
small('Один коммит — несколько запусков',69,560,490)
# Tools branch is separate from the current case hierarchy on the next slide.
line(522,483,73,'B5BEC6',2);rect(593,337,2,215,'B5BEC6')
for y in [337,443,549]:line(594,y,42,'B5BEC6',2)
for j,(tool,meaning,c) in enumerate([('OpenGrep','Код: правило, файл, строка',COBALT),('Trivy','Зависимости: компонент и CVE',TEAL),('Gitleaks','Возможные секреты',GOLD)]):
 y=305+j*106;rect(636,y,7,67,c);text(tool,660,y,537,29,INK,True);text(meaning,661,y+42,536,22,MUTED)
footnote('Проект → коммит → запуск → отчёт инструмента → конкретный случай. История запусков раздельная.')
for i,s in enumerate(slides,1):
 for o in s['ops']:
  if o['kind']=='text' and o['x']==1130 and o['y']==43:o['text']=f'{i:02d} / {len(slides)}'
