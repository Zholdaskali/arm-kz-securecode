"""A deliberate human decision, separate from scanner output and CI exceptions."""
from datetime import datetime
from zoneinfo import ZoneInfo
from django import forms
from django.utils import timezone

CHOICES=(('confirmed','Подтверждена — требуется исправление'),
         ('false_positive','Ложное срабатывание'),('fixed','Исправлена — проверено человеком'),
         ('accepted','Риск временно принят'))


class AlmatyDateTimeField(forms.DateTimeField):
    def to_python(self,value):
        if isinstance(value,str) and value.strip():
            try:
                parsed=datetime.fromisoformat(value)
                if parsed.tzinfo is None:value=parsed.replace(tzinfo=ZoneInfo('Asia/Almaty'))
            except ValueError:pass
        return super().to_python(value)


class DecisionSelect(forms.Select):
    allow_risk=True

    def create_option(self,*args,**kwargs):
        option=super().create_option(*args,**kwargs)
        if option['value']=='accepted' and not self.allow_risk:
            option['attrs']['disabled']=True
        return option


class DecisionForm(forms.Form):
    decision=forms.ChoiceField(label='Результат разбора',choices=(('', 'Выберите результат разбора'),)+CHOICES,widget=DecisionSelect)
    reason=forms.CharField(label='Обоснование и доказательства',min_length=10,max_length=6000,
                           widget=forms.Textarea(attrs={'rows':5,'placeholder':'Что проверено, почему принято решение, ссылка на исправление или доказательства.'}))
    expires_at=AlmatyDateTimeField(label='Срок принятия риска (время Алматы)',required=False,
                                   widget=forms.DateTimeInput(attrs={'type':'datetime-local'},format='%Y-%m-%dT%H:%M'))
    revision=forms.CharField(required=False,max_length=64,widget=forms.HiddenInput)

    def clean(self):
        data=super().clean()
        if data.get('decision')=='accepted':
            expiry=data.get('expires_at')
            if not expiry or expiry<=timezone.now():
                self.add_error('expires_at','Укажите будущий срок действия принятия риска.')
        return data
