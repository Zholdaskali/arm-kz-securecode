"""Small same-origin DefectDojo API v2 client; never follows redirects with tokens."""
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid


class DojoError(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise DojoError('API redirect refused')


class Client:
    def __init__(self, url, token, ca_file=None):
        parsed = urllib.parse.urlsplit(url)
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError('invalid API URL')
        if parsed.scheme != 'https' and not (parsed.scheme == 'http' and parsed.hostname in ('127.0.0.1', 'localhost', '::1')):
            raise ValueError('HTTPS required except on loopback')
        if not token.strip() or '\n' in token.strip():
            raise ValueError('invalid API token')
        self.base = url.rstrip('/') + '/api/v2/'
        self.token = token.strip()
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(
            context=ssl.create_default_context(cafile=ca_file)))

    def request(self, path, method='GET', data=None, upload=None, upload_name='report.json'):
        if path.startswith(('/', 'http:','https:')) or '..' in path.split('/'):
            raise ValueError('relative API path required')
        headers = {'Authorization': 'Token ' + self.token, 'Accept': 'application/json'}
        body = None
        if upload is not None:
            if upload_name not in ('report.json','report.xml'):
                raise ValueError('unsupported upload filename')
            boundary = 'securecode-' + uuid.uuid4().hex
            parts = []
            for key, value in data.items():
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{str(value).lower() if isinstance(value, bool) else value}\r\n'.encode())
            media_type = 'application/xml' if upload_name == 'report.xml' else 'application/json'
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{upload_name}"\r\nContent-Type: {media_type}\r\n\r\n'.encode())
            parts += [upload, f'\r\n--{boundary}--\r\n'.encode()]
            body = b''.join(parts)
            headers['Content-Type'] = 'multipart/form-data; boundary=' + boundary
        elif data is not None:
            body = json.dumps(data).encode()
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.base + path, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=120) as response:
                content = response.read(32 * 1024 ** 2 + 1)
                if len(content) > 32 * 1024 ** 2:
                    raise DojoError('API response too large')
                return json.loads(content) if content else None
        except urllib.error.HTTPError as error:
            raise DojoError(f'API returned HTTP {error.code}') from None
        except (urllib.error.URLError, TimeoutError, ValueError) as error:
            raise DojoError('API request failed: ' + type(error).__name__) from None

    def list(self, endpoint, **query):
        result = []
        for offset in range(0, 100000, 100):
            response = self.request(endpoint + '/?' + urllib.parse.urlencode(dict(query, limit=100, offset=offset)))
            rows = response['results']
            result.extend(rows)
            if not response.get('next'):
                return result
        raise DojoError('API pagination limit exceeded')
