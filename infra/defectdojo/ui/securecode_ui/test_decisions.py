from datetime import timedelta
from django.test import SimpleTestCase
from django.utils import timezone
from .decision_form import DecisionForm


class DecisionFormTests(SimpleTestCase):
    def test_reason_is_required_and_not_just_whitespace(self):
        self.assertFalse(DecisionForm({'decision':'confirmed','reason':' '}).is_valid())
    def test_risk_requires_future_expiration(self):
        self.assertFalse(DecisionForm({'decision':'accepted','reason':'test reason'}).is_valid())
        self.assertFalse(DecisionForm({'decision':'accepted','reason':'test reason','expires_at':timezone.now()-timedelta(days=1)}).is_valid())
    def test_confirmed_requires_no_expiration(self):
        self.assertTrue(DecisionForm({'decision':'confirmed','reason':'Reviewed source and confirmed.'}).is_valid())

    def test_expiration_is_almaty_even_when_user_timezone_is_utc(self):
        from django.utils.timezone import override
        from .decision_form import AlmatyDateTimeField
        with override('UTC'):
            value=AlmatyDateTimeField().clean('2030-01-01T17:00')
        self.assertEqual(value.utcoffset(),timedelta(hours=5))
