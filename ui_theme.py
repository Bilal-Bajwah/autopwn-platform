"""Injects the AutoPwn cyber theme (static/theme.css and static/theme.js) into the
login / dashboard HTML pages.

The templates are not edited at all: an after_request hook adds one stylesheet and
one script tag to HTML responses that contain the login or dashboard UI. To switch
the theme off, remove the init_theme(app) line from app.py and restart the server.
"""
import os

from flask import request

_STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
_MARKERS = ("Sign in", "Forgot password", "Reset password", "Change password")
_SKIP_PREFIXES = ("/static", "/home", "/api")


def _ver(name):
    """File mtime as cache-buster, so edits to the theme show up without a hard refresh."""
    try:
        return str(int(os.path.getmtime(os.path.join(_STATIC, name))))
    except OSError:
        return "0"


def init_theme(app):
    @app.after_request
    def _inject_theme(resp):
        try:
            if resp.status_code != 200 or resp.mimetype != "text/html":
                return resp
            if resp.direct_passthrough or request.path.startswith(_SKIP_PREFIXES):
                return resp
            html = resp.get_data(as_text=True)
            if "/static/theme.css" in html or "</head>" not in html or "</body>" not in html:
                return resp
            if not any(marker in html for marker in _MARKERS):
                return resp
            css = '<link rel="stylesheet" href="/static/theme.css?v=%s">' % _ver("theme.css")
            js = '<script src="/static/theme.js?v=%s" defer></script>' % _ver("theme.js")
            html = html.replace("</head>", css + "\n</head>", 1)
            i = html.rfind("</body>")
            html = html[:i] + js + "\n" + html[i:]
            resp.set_data(html)
        except Exception:  # the theme is cosmetic: never break a page because of it
            pass
        return resp

    return app
