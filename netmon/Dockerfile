# Built by Home Assistant from the folder that deploy/build-home-assistant-app.sh assembles.
FROM ghcr.io/home-assistant/base-python:3.14-alpine3.24

# iproute2: the Scanner needs `ip -json`, which Alpine's built-in ip lacks.
RUN apk add --no-cache nmap iproute2

COPY pyproject.toml /build/
COPY src /build/src
RUN pip install --no-cache-dir /build && rm -rf /build

COPY run.sh /
RUN chmod +x /run.sh
CMD ["/run.sh"]
