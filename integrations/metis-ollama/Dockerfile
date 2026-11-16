# Base is the locally verified image built from Arm Metis a607518cf3baf35d5078e3eef826cc806a11fb78.
# Verify its ID before building; see docs/metis-ollama.md.
FROM securecode-metis:a607518
USER root
COPY . /opt/securecode-metis-ollama
RUN /usr/local/bin/python -m pip install --no-cache-dir --no-deps \
    --target /app/.venv/lib/python3.13/site-packages /opt/securecode-metis-ollama
USER metisuser
