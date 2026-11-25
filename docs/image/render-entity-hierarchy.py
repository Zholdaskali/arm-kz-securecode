"""Render the same editable SVG and PNG diagram without generative image tools."""
from pathlib import Path
from html import escape
from PIL import Image,ImageDraw,ImageFont
W,H=2600,2220
root=Path(__file__).resolve().parent
im=Image.new('RGB',(W,H),'#f3f6fc');d=ImageDraw.Draw(im);svg=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',f'<rect width="{W}" height="{H}" fill="#f3f6fc"/>']
fontdirs=[Path('/System/Library/Fonts/Supplemental'),Path('/usr/share/fonts/truetype/dejavu')]
def font(size,bold=False):
    for folder in fontdirs:
        for name in (['Arial Bold.ttf','DejaVuSans-Bold.ttf'] if bold else ['Arial.ttf','DejaVuSans.ttf']):
            if (folder/name).exists():return ImageFont.truetype(str(folder/name),size)
    raise RuntimeError('Install Arial or DejaVu Sans with Cyrillic support')
def text(x,y,value,size=28,color='#1b2d4c',bold=False):
    d.text((x,y),value,font=font(size,bold),fill=color)
    svg.append(f'<text x="{x}" y="{y+size}" fill="{color}" font-family="Arial,DejaVu Sans,sans-serif" font-size="{size}" font-weight="{700 if bold else 400}">{escape(value)}</text>')
def box(x,y,w,h,title,lines=(),fill='white',accent='#2563eb',title_size=32):
    d.rounded_rectangle((x,y,x+w,y+h),radius=20,fill=fill,outline='#d7e1ef',width=2)
    d.rounded_rectangle((x,y,x+8,y+h),radius=3,fill=accent)
    svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="20" fill="{fill}" stroke="#d7e1ef" stroke-width="2"/><rect x="{x}" y="{y}" width="8" height="{h}" fill="{accent}"/>')
    text(x+30,y+22,title,title_size,bold=True)
    for i,line in enumerate(lines):text(x+30,y+72+37*i,line,27)
def arrow(points,color='#7890b2'):
    d.line(points,fill=color,width=5)
    x,y=points[-1];px,py=points[-2]
    if abs(x-px)>abs(y-py):tri=[(x,y),(x-14 if x>px else x+14,y-9),(x-14 if x>px else x+14,y+9)]
    else:tri=[(x,y),(x-9,y-14 if y>py else y+14),(x+9,y-14 if y>py else y+14)]
    d.polygon(tri,fill=color)
    svg.append('<polyline points="'+' '.join(f'{a},{b}' for a,b in points)+f'" fill="none" stroke="{color}" stroke-width="5"/>')
    svg.append('<polygon points="'+' '.join(f'{a},{b}' for a,b in tri)+f'" fill="{color}"/>')
text(80,45,'AFM SecureCode · сущности и область решений',32,'#2563eb',True)
text(80,105,'Одна история проверок — три способа разбора',53,bold=True)
text(80,185,'Карточки помогают организовать работу. Сигналы и CVE сохраняют доказательства.',30)
xs=[80,910,1740];centres=[470,1300,2130]
box(xs[0],260,780,190,'ПРОЕКТ', ['Репозиторий · команда · ветка.', 'Собственная область отчётности.'],fill='#eaf1ff')
box(xs[1],260,780,190,'КОММИТ', ['SHA · автор Git · версия исходников.', 'На один коммит бывает несколько запусков.'],fill='#eaf1ff')
box(xs[2],260,780,190,'ЗАПУСК ПРОВЕРКИ', ['Run ID · время · профиль · версия правил.', 'Отдельный сохранённый отчёт запуска.'],fill='#eaf1ff')
arrow([(860,355),(910,355)]);arrow([(1690,355),(1740,355)])
arrow([(2130,450),(2130,545),(470,545),(470,610)])
arrow([(1300,545),(1300,610)]);arrow([(2130,545),(2130,610)])
text(80,485,'Инструменты работают параллельно; результаты привязаны к конкретному запуску.',29)
box(xs[0],610,780,145,'OpenGrep · SAST', ['Сигналы по исходному коду.'])
box(xs[1],610,780,145,'Trivy · SCA', ['Компонент + версия + известная CVE.'],accent='#7c3aed')
box(xs[2],610,780,145,'Gitleaks · Secrets', ['Возможные ключи и токены.'],accent='#b45309')
for cx in centres:arrow([(cx,755),(cx,810)])
box(xs[0],810,780,365,'КАРТОЧКА КАТЕГОРИИ', ['Например: SQL-инъекция · CWE-89.', 'Внутри — 4 отдельных случая:', 'SQL-01: поиск клиента', 'SQL-02: поиск заказа', 'SQL-03: выгрузка счетов', 'SQL-04: журнал событий', 'У каждого — свои сигналы и правила.'],fill='#fff8e6',accent='#d6a129')
box(xs[1],810,780,365,'КАРТОЧКА КОМПОНЕНТА', ['Например: jackson-databind 2.9.9.', 'Ключ: проект + экосистема + полное имя', 'компонента + версия; ветки разделены.', 'Внутри: 59 CVE и места использования.', 'Одна задача обновления, много CVE.', 'В демо: 8 компонентов → 80 CVE.', '80 CVE ≠ 80 задач обновления.'],fill='#f4efff',accent='#7c3aed')
box(xs[2],810,780,365,'ЗАПИСИ ПО СЕКРЕТАМ', ['Отдельные записи по правилу и месту.', 'Разные ключи не разрешаются вместе.', 'В демо: 7 сигналов для 6 сервисов.', 'GitHub · GitLab · AWS · Slack', 'Stripe · SendGrid', 'Все учебные ключи искусственные.', 'Значения в отчётах замаскированы.'],fill='#fff7ed',accent='#b45309')
for cx in centres:arrow([(cx,1175),(cx,1230)])
box(xs[0],1230,780,310,'РЕШЕНИЕ КОНКРЕТНОГО СЛУЧАЯ', ['Фрагмент + правила + контекст.', 'Решение одного места не разрешает другие.', 'Изменился снимок контекста —', 'нужен повторный разбор.', 'Категория не имеет общего разрешения.'],fill='#edf8f3',accent='#16845d',title_size=28)
box(xs[1],1230,780,310,'РЕШЕНИЕ ПО CVE И МЕСТУ', ['У каждой CVE и места — своё решение.', 'Неприменимость одной CVE', 'не разрешает остальные.', 'Выбор версии → обновление → проверка.', 'Переноса решений между SCA-запусками', 'пока нет. Общего разрешения компонента нет.'],fill='#edf8f3',accent='#16845d',title_size=28)
box(xs[2],1230,780,310,'РЕШЕНИЕ ПО ОТДЕЛЬНОЙ ЗАПИСИ', ['Проверить назначение и применимость.', 'Действующий секрет требует устранения', 'утечки и отзыва / ротации ключа.', 'Решение не переносится автоматически', 'на следующие Secrets-проверки.'],fill='#edf8f3',accent='#16845d',title_size=28)
for cx in centres:arrow([(cx,1540),(cx,1610),(1300,1610),(1300,1670)])
box(80,1670,2440,255,'ЧЕРНОВИК ОТЧЁТА ДЛЯ ТИМЛИДА', ['Проект → коммит → запуск → инструменты → сигналы → карточки → отдельные решения.', 'Раздельные показатели: случаи SAST, компоненты SCA, связанные CVE, секреты и места использования.', 'Автор решения · обоснование · доказательства · срок временного принятия риска.', 'Тимлид проверяет и оформляет решение сам. Зелёный pipeline не является его подписью.'],fill='#eaf1ff')
text(95,1975,'Почему разделяем',34,bold=True)
text(95,2030,'История запусков не раздувает текущую очередь. Обновление библиотеки объединяет работу, но не решения по CVE.',28)
text(95,2075,'Одно разрешение не скрывает другие опасные места. У каждого числа понятны единица, область и источник.',28)
text(95,2150,'Сигнал не доказывает уязвимость. Автоматическое разрешение merge по решениям Dojo пока не подключено.',27,'#94611a',True)
svg.append('</svg>')
im.save(root/'securecode-entity-hierarchy.png')
(root/'securecode-entity-hierarchy.svg').write_text('\n'.join(svg))
print('Rendered',root/'securecode-entity-hierarchy.png')
