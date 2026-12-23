"""Local CSPM Flask application."""

import json
import os
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe

import boto3
from flask import Flask, request
from flask_wtf.csrf import CSRFProtect

from cspm.database.connection import connect

from .jobs import ScanJobs


def create_app(config=None):
    from .routes import web

    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("CSPM_FLASK_SECRET_KEY") or token_urlsafe(32),
        DATABASE_CONNECT=connect,
        AWS_SESSION_FACTORY=boto3.Session,
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=64 * 1024,
        PAGE_SIZE=25,
    )
    if config:
        app.config.update(config)
    CSRFProtect(app)
    app.extensions["scan_jobs"] = ScanJobs(app.config["AWS_SESSION_FACTORY"], app.config["DATABASE_CONNECT"])
    app.register_blueprint(web)

    @app.template_filter("local_time")
    def local_time(value):
        return datetime.fromisoformat(value).astimezone(timezone(timedelta(hours=8))).strftime(
            "%d %b %Y, %H:%M:%S SGT")

    @app.template_filter("duration")
    def duration(run):
        seconds = (datetime.fromisoformat(run["finished_at"]) - datetime.fromisoformat(run["started_at"])).total_seconds()
        return f"{int(seconds // 60)}m {seconds % 60:.1f}s" if seconds >= 60 else f"{seconds:.1f}s"

    @app.template_filter("percentage")
    def percentage(value):
        return "Unavailable" if value is None else f"{value:.2f}%"

    @app.template_filter("pretty_json")
    def pretty_json(value):
        return json.dumps(value, ensure_ascii=False, indent=2)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    return app
