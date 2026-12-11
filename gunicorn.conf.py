"""Gunicorn settings picked up automatically when the process starts as `gunicorn app:app`.

Render's dashboard start command overrides this file when it passes the same
flags. The command that lets this file win is exactly:

    gunicorn app:app
"""
import os

bind = "0.0.0.0:" + str(os.environ.get("PORT", "10000"))
workers = 1
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "8"))
timeout = int(os.environ.get("GUNICORN_TIMEOUT", "120"))
graceful_timeout = 30
max_requests = 5000
max_requests_jitter = 500
accesslog = "-"
errorlog = "-"
