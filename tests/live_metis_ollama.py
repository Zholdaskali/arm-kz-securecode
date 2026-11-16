"""Opt-in contract tests inside the pinned Metis Docker image; no host packages."""
import json
import os
import unittest

from pydantic import BaseModel, ConfigDict
from metis.providers.ollama import OllamaProvider


class Answer(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    answer: str


def provider():
    cls = OllamaProvider
    if os.environ.get('SECURECODE_METIS_ADAPTER') == '1':
        from securecode_metis_ollama import LocalOllamaProvider
        cls = LocalOllamaProvider
    return cls({'model': os.environ.get('SECURECODE_METIS_MODEL', 'securecode-metis-qwen25-3b-16k'),
                'base_url': 'http://host.docker.internal:11434/v1',
                'max_retries': 0})


class LocalStructuredOutputTests(unittest.TestCase):
    def test_schema_extracts_string_instead_of_schema_description(self):
        # Regression: the original function-calling path returns an object or no parsed result.
        chat = provider().get_chat_model(temperature=0, max_tokens=128,
                    reasoning_effort=os.environ.get('SECURECODE_METIS_REASONING_EFFORT'))
        result = chat.with_structured_output(
            Answer, method='function_calling', include_raw=True
        ).invoke('The answer is OK. Extract it into the answer field.')
        self.assertIsNone(result['parsing_error'])
        self.assertIsInstance(result['parsed'], Answer)
        self.assertTrue(result['parsed'].answer.strip())

    def test_explicit_values_are_not_replaced_by_a_constant_fallback(self):
        chat = provider().get_chat_model(temperature=0, max_tokens=128,
                    reasoning_effort=os.environ.get('SECURECODE_METIS_REASONING_EFFORT'))
        structured = chat.with_structured_output(Answer, method='function_calling')
        self.assertEqual(structured.invoke('Set answer to the two letters OK, no other words.').answer, 'OK')
        self.assertEqual(structured.invoke('Set answer to the two letters NO, no other words.').answer, 'NO')


if __name__ == '__main__':
    unittest.main(verbosity=2)
