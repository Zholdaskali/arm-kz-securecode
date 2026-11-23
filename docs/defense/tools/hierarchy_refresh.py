"""Explicit SAST relationship diagram: grouping, case, fragment, decision, observations."""
page(12,'КАК УСТРОЕН РАЗБОР')
headline('Одна карточка. Разные случаи.',x=64,y=112,w=1150,s=53)
small('Пример SAST: категория объединяет навигацию, решение относится к конкретному месту.',68,191,1140)
# Parent category and vertical split.
rect(68,250,1140,67,INK);text('Карточка категории: возможная SQL-инъекция',89,268,1098,29,PAPER,True)
rect(350,317,2,38,'A7AFB8');rect(923,317,2,38,'A7AFB8')
# Two distinct concrete cases, with exact fragment identity and independent decisions.
for x,title,place,status,color in [(68,'Случай A','CustomerSearch.java / фрагмент A','Ложный сигнал',TEAL),(649,'Случай B','OrderLookup.java / фрагмент B','Требует разбора',COBALT)]:
 rect(x,355,559,151,SOFT);rect(x,355,7,151,color)
 text(title,x+22,370,515,30,INK,True);text(place,x+22,416,515,23,MUTED)
 text('Решение: '+status,x+22,458,515,23,color,True)
# Three observations from different runs converge on case A, separate observation goes to case B.
for x in [155,328,501]:rect(x+68,507,2,26,'A7AFB8')
for j,label in enumerate(['Запуск 1','Запуск 2','Запуск 3']):
 x=87+j*174;rect(x,533,161,45,PAPER);line(x,533,161,'A7AFB8',2);text(label,x+9,545,145,21,INK)
rect(927,507,2,26,'A7AFB8');line(754,533,345,'A7AFB8',2);text('Сигнал в другом месте',765,545,333,21,INK)
small('3 наблюдения → 1 сопоставимый случай',89,597,545,TEAL)
small('Отдельный случай и отдельное решение',672,597,525)
footnote('Для неизменённого сопоставимого SAST-контекста. История сохраняется, повтор не создаёт новую задачу.')
slides[12].update(title='Одна карточка. Разные случаи.',notes='Схема раскрывает текущую иерархию SAST. Карточка категории, например SQL-инъекции, служит общей навигацией. Внутри находятся независимые случаи, иногда в разговоре называемые инцидентами. Случай ещё не означает подтверждённый инцидент ИБ. Он относится к конкретному проекту и ветке, категории, файлу, диапазону и отпечатку фрагмента, а также хешу проверяемого снимка и поколению политики. У каждого случая своё решение. Наблюдения запусков1,2,3 при сопоставимой неизменённой идентичности ссылаются на один случай A. Сырые отчёты и наблюдения остаются, но их не нужно считать тремя открытыми задачами. Решение false positive у A не распространяется на B: другой кусок кода с тем же правилом требует собственного разбора. Изменение даже другого файла снимка или правил может потребовать нового случая. Группировка эвристическая и не доказывает общую первопричину. Схема отражает логический разбор, а не физическое удаление дубликатов из БД: snapshot-копии ещё сохраняются. Для SCA и Secrets автоматический перенос решений между запусками не заявлен. Решения в схеме иллюстративные.',sources='scripts/sast_lifecycle.py; infra/defectdojo/ui/securecode_ui/case_cards.py; docs/03-capabilities-and-architecture.md')
for i,s in enumerate(slides,1):
 for o in s['ops']:
  if o['kind']=='text' and o['x']==1130 and o['y']==43:o['text']=f'{i:02d} / {len(slides)}'
