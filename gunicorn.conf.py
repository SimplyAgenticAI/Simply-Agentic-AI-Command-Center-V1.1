"""Gunicorn settings picked up automatically when the process starts as `gunicorn app:app`.

These match the live Render setting:

    GUNICORN_CMD_ARGS="--threads 4 --worker-class gthread --max-requests 5000 --max-requests-jitter 500"

That env var overrides this file for the flags it names. The values here are the
same, so a start without that env var still uses 4 gthread threads.
"""
import os

bind = "0.0.0.0:" + str(os.environ.get("PORT", "10000"))
workers = 1
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
timeout = int(os.environ.get("GUNICORN_TIMEOUT", "120"))
graceful_timeout = 30
max_requests = 5000
max_requests_jitter = 500
accesslog = "-"
errorlog = "-"
