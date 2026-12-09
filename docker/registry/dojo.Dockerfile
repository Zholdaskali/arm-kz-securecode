FROM defectdojo/defectdojo-django:3.5.102@sha256:19d2510e0b9698f7214462630c795fb5efe2f4258a1606e928ecb5531dd2047b
COPY --chmod=0555 ui /app/securecode-ui
COPY --chmod=0444 ui/local_settings.py /app/dojo/settings/local_settings.py
