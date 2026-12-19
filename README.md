# VulnLend

**A deliberately vulnerable digital-lending web app for security training.**

VulnLend imitates a small loan app: customers log in with a one-time code, apply for loans, view their loans, upload ID documents and change their payout bank account. It is full of security flaws on purpose, modelled on the kinds of weaknesses that put real lending customers at risk: account takeover, exposed personal data, tampered loan terms and diverted payouts.

Use it to practise web application vulnerability assessment and penetration testing (VAPT), and to write professional findings reports.

> ⚠️ **Insecure by design.** Run it only on your own computer. Never deploy it, never expose it to a network, and never reuse its code. All people, phone numbers, BVNs and account numbers are fictional.

## Run it

Needs Python 3.10 or later. Nothing to install.

```bash
python -m vulnlend
```

Then open http://127.0.0.1:8000. One-time login codes are printed in the terminal, which stands in for the SMS gateway. The database and uploads reset every time you start the app.

The app refuses to bind to anything except this computer unless you pass `--i-understand-this-is-insecure`. Don't.

## Scope for testing

| Item | Details |
| --- | --- |
| Target | Your local copy at `http://127.0.0.1:8000` only |
| Test account | Username `ada`, password `password1` (an ordinary customer) |
| Approach | Grey box: you have one customer account and this README, but not the answers |
| Out of scope | Denial of service, attacks on the host machine, anything not running locally |

## What to look for

VulnLend contains **more than ten** distinct weaknesses across these [OWASP Top 10:2025](https://top10.owasp.org/2025/) categories:

- A01:2025 Broken Access Control
- A02:2025 Security Misconfiguration
- A04:2025 Cryptographic Failures
- A05:2025 Injection
- A06:2025 Insecure Design
- A07:2025 Authentication Failures

Use the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) to plan your tests.

Each finding in your report should cover: title, severity (for example CVSS 3.1), affected endpoint, steps to reproduce, evidence (request and response or screenshot), business impact for a lender and its customers, and recommended fix.

The answers are not published, so reports can show genuine work. Tests in `tests/` check only normal user journeys.

## Roadmap

- [ ] Publish a findings report from a full test of v0.1
- [ ] A fixed version, with each change linked to the finding it closes
- [ ] More lending-specific scenarios: device-lock bypass, repayment tampering, KYC document fraud

## Licence

MIT. See [LICENSE](LICENSE).
