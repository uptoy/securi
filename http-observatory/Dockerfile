# http-observatory

FROM python:3.11@sha256:540a82a61964e04df689de5f0a278cf15e192b5689df41a252f76b46786c6867
MAINTAINER https://github.com/mozilla/http-observatory

RUN groupadd --gid 1001 app && \
    useradd --uid 1001 --gid 1001 --shell /usr/sbin/nologin app
RUN install -o app -g app -d /var/run/httpobs /var/log/httpobs

WORKDIR /app

COPY pyproject.toml poetry.lock .
RUN pip install poetry && \
    poetry config virtualenvs.create false && \
    poetry install

COPY httpobs httpobs
RUN poetry install --no-dev

ENV PYTHONPATH $PYTHONPATH:/app

USER app
