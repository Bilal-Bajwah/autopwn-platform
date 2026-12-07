"""m9u: remediation entries for the CAPTCHA/bot-protection verification check."""
from remediation_kb_ext2 import _pick, _refs


def apply(entries, aliases, e):
    eff = lambda *w: _pick(entries, "effort", list(w))
    pri = lambda *w: _pick(entries, "priority", list(w))
    R = lambda *p: _refs(entries, list(p))

    entries.setdefault("Missing CAPTCHA/Bot Protection", e(
        "A sensitive form (login, signup, or password reset) has no CAPTCHA or other bot-protection widget.",
        "Automated tools can submit the form at high volume for credential stuffing, account creation fraud, or password-reset abuse, with nothing slowing them down.",
        ["Add a CAPTCHA (reCAPTCHA, hCaptcha, or Turnstile) to every sensitive form.",
         "Combine it with server-side rate limiting, since a CAPTCHA alone is not a complete defense.",
         "Prioritize the highest-risk forms first: login, signup, and password reset."],
        {"html": '<div class="g-recaptcha" data-sitekey="YOUR_SITE_KEY"></div>\n'
                 '<script src="https://www.google.com/recaptcha/api.js" async defer></script>'},
        "Reload the form and confirm a CAPTCHA widget renders; submit without completing it and confirm the server rejects the request.",
        eff("low", "medium"), pri("medium", "high"),
        R(("OWASP Automated Threats to Web Applications", "https://owasp.org/www-project-automated-threats-to-web-applications/"))))

    entries.setdefault("CAPTCHA Not Enforced Server-Side", e(
        "A CAPTCHA widget is shown in the page, but the server accepts the form submission even when the CAPTCHA token is missing entirely.",
        "The CAPTCHA provides no real protection: an attacker can script requests directly to the form's submission endpoint and skip the widget altogether, since the server never checks it.",
        ["Verify the CAPTCHA token server-side on every submission, using the provider's verification API, before processing the request.",
         "Reject the request outright (do not silently continue) when the token is missing, blank, or fails verification.",
         "Never rely on the widget's presence in the page alone; client-side-only checks are trivially bypassed."],
        {"python": "import requests\n"
                   "def verify_captcha(token):\n"
                   "    r = requests.post('https://www.google.com/recaptcha/api/siteverify',\n"
                   "                       data={'secret': SECRET_KEY, 'response': token})\n"
                   "    return r.json().get('success', False)\n\n"
                   "if not verify_captcha(request.form.get('g-recaptcha-response')):\n"
                   "    abort(400)"},
        "Submit the form with the captcha token field removed entirely: the server must reject the request, not process it.",
        eff("low"), pri("high"),
        R(("OWASP Automated Threats to Web Applications", "https://owasp.org/www-project-automated-threats-to-web-applications/"))))
