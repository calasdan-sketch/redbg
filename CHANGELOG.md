# Changelog

## 0.2.2 - 2026-11-27

- Redaction and `redbg scan` now also catch: a password stated in prose (`my password is hunter2`; the value must contain a digit or symbol, or be quoted, to keep false positives low), `Authorization: Basic <base64>`, AWS temporary keys (`ASIA...`), Stripe `sk_live_` / `rk_live_` (and `_test_`) keys, and JWTs. GitHub, Slack, Google and PEM shapes were already covered and now have tests.
- README: the Secrets section lists what is and is not caught.

## 0.2.1 - 2026-11-27

- Redaction and `redbg scan` now also catch credentials typed into free text: `NAME=value` / `name: value` where the name contains `api_key`, `secret`, `token`, `password`, `passwd` or `pwd`; `Bearer <token>` (the token must contain a digit); the password in `scheme://user:password@host`; and `curl -u user:password`. Only the secret part is replaced. Before, these passed through unredacted and `redbg scan` reported "clean".
- README: the Secrets section now lists exactly what is and is not caught.

## 0.2.0 - 2026-11-27

- New `redbg demo`: makes two sample runs and diffs them, so a first run needs no Recorder script.
- New `--ignore-arg`: ignore volatile arguments (request ids, timestamps) when diffing two runs.
- Plain errors instead of a bare argparse message when run with no arguments or a bad path.
