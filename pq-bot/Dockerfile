FROM python:3.13-alpine3.22

RUN apk add --no-cache ca-certificates git openssl && openssl version

WORKDIR /workspace

COPY pq-bot/pq_bot.py /opt/pq-bot/pq_bot.py
COPY pq-bot/entrypoint.sh /opt/pq-bot/entrypoint.sh
COPY scripts/verify_index_snapshot.py /opt/scripts/verify_index_snapshot.py
RUN chmod +x /opt/pq-bot/entrypoint.sh

ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["/opt/pq-bot/entrypoint.sh"]
