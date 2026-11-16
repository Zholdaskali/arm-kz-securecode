"""Optional local provider for pinned Metis 2.0; never repairs model decisions."""
from urllib.parse import urlsplit

from langchain_openai import ChatOpenAI
from metis.providers.ollama import OllamaProvider


class SchemaOllamaChat(ChatOpenAI):
    def with_structured_output(self, schema=None, *, method='function_calling',
                               include_raw=False, strict=None, **kwargs):
        if method not in ('function_calling', 'json_schema'):
            raise ValueError('Local Metis provider requires a JSON schema')
        # Metis requests function_calling. Ollama enforces types through response_format,
        # not through descriptions of tool arguments. Pydantic still validates output.
        return super().with_structured_output(
            schema, method='json_schema', include_raw=include_raw, strict=True, **kwargs)


class LocalOllamaProvider(OllamaProvider):
    def __init__(self, config):
        endpoint = urlsplit(config.get('base_url') or self.DEFAULT_BASE_URL)
        if (endpoint.scheme != 'http' or endpoint.hostname not in
                ('localhost', '127.0.0.1', 'host.docker.internal') or
                endpoint.username or endpoint.password or endpoint.query or
                endpoint.fragment or endpoint.path.rstrip('/') != '/v1'):
            raise ValueError('This provider accepts only a local Ollama /v1 endpoint')
        super().__init__(config)

    def get_chat_model(self, *args, **kwargs):
        base = super().get_chat_model(*args, **kwargs)
        settings = base.model_dump()
        settings.update(use_responses_api=False, request_timeout=120.0, max_retries=0,
                        callbacks=base.callbacks, tags=base.tags, metadata=base.metadata)
        return SchemaOllamaChat.model_validate(settings)
