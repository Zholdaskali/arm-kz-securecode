"""Offline protocol-boundary tests. Run in the Metis image, not host unittest discovery."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from threading import Thread
import unittest

from pydantic import BaseModel, ConfigDict, ValidationError
from langchain_core.callbacks import BaseCallbackHandler
from openai import LengthFinishReasonError
from metis.engine.model_tool_runner import ModelOutputLimitError, require_completed_model_response
from securecode_metis_ollama import LocalOllamaProvider


class Answer(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    answer: str


@contextmanager
def local_reply(content, finish='stop', callbacks=None):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            body = json.dumps({'id':'chatcmpl-local-test','object':'chat.completion',
                'created':1,'model':'local-test','choices':[{'index':0,
                'message':{'role':'assistant','content':content},'finish_reason':finish}],
                'usage':{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2}}).encode()
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    server = HTTPServer(('127.0.0.1',0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        p = LocalOllamaProvider({'model':'local-test','base_url':f'http://127.0.0.1:{server.server_port}/v1'})
        yield p.get_chat_model(temperature=0,max_tokens=128,callbacks=callbacks)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class ProviderBoundaryTests(unittest.TestCase):
    def test_usage_and_trace_callbacks_survive_provider_conversion(self):
        class Recorder(BaseCallbackHandler):
            completions = 0
            def on_llm_end(self, response, **kwargs):
                self.completions += 1
        recorder = Recorder()
        with local_reply('{"answer":"OK"}', callbacks=[recorder]) as chat:
            result = chat.with_structured_output(Answer, method='function_calling').invoke('Extract answer')
        self.assertEqual(result.answer, 'OK')
        self.assertEqual(recorder.completions, 1)

    def test_remote_or_credentialed_endpoint_is_rejected_before_network(self):
        for endpoint in ('https://example.com/v1','http://127.0.0.1.evil.test/v1',
                         'http://user:pass@localhost:11434/v1',
                         'http://localhost:11434/v1?target=external'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                LocalOllamaProvider({'model':'local-test','base_url':endpoint})

    def test_invalid_server_payload_is_not_repaired_into_a_decision(self):
        with local_reply('{"answer":{"type":"string","value":"OK"}}') as chat:
            with self.assertRaises(ValidationError):
                chat.with_structured_output(Answer,method='function_calling',include_raw=True).invoke('Extract answer')

    def test_output_limit_is_rejected_even_when_json_is_parseable(self):
        with local_reply('{"answer":"OK"}',finish='length') as chat:
            # A syntactically complete prefix must not make a truncated run successful.
            with self.assertRaises((ModelOutputLimitError, LengthFinishReasonError)):
                result = chat.with_structured_output(Answer,method='function_calling',include_raw=True).invoke('Extract answer')
                require_completed_model_response(result['raw'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
