# dockerfile-security-guard

**100% offline Dockerfile & Docker Compose security, image-bloat, and size auditor.**
Pure Python 3.9+ stdlib — zero external runtime dependencies, zero network calls.

## Quick Start

```bash
pip install dockerfile-security-guard
dockerfile-security-guard check Dockerfile
dockerfile-security-guard check docker-compose.yml --format markdown
dockerfile-security-guard check . --format json --fail-on high
```

## Rules Covered (24 Rules)

- **Dockerfile (`DF001`–`DF016`)**: Hardcoded ENV/ARG secrets, piping curl/wget to shell, running as root, unpinned `:latest` or missing base tag, remote/archive ADD, `chmod 777`, `sudo`, exposed SSH port 22, disabled TLS verification, missing `HEALTHCHECK`, heavy non-slim base images, `apt-get` missing `--no-install-recommends` or cache cleanup, `pip install` without `--no-cache-dir`, `apk add` without `--no-cache`, broad `COPY . .` before dependency installation.
- **Docker Compose (`DC001`–`DC008`)**: `privileged: true`, `/var/run/docker.sock` mount, dangerous `cap_add` (`ALL`, `SYS_ADMIN`, etc.), `network_mode: host` / `pid: host` / `ipc: host`, plaintext secrets in `environment`, unpinned images, explicit `user: root`, unconfined `seccomp`/`apparmor`.
- **A–F Security & Bloat Grade** + line-by-line fix hints.

## Ecosystem

- **Free Browser Checker (100% Client-Side):** https://tlf2232003-lgtm.github.io/dev-finance-tools/dockerfile-security-checker.html
- **Free VS Code / Cursor Extension:** https://github.com/tlf2232003-lgtm/vscode-dockerfile-security-guard
- **Pro CI/CD & Monorepo Toolkit ($24):** https://soldevtools.sell.app/product/dockerfile-security-ci-pro-v10
  Monorepo scanner, `.dockerignore` hygiene, MB size savings estimator, `allowlist.json` suppressions with expiry/owner tracking, HTML executive report, SARIF 2.1.0 for GitHub Code Scanning, and GitHub Actions / GitLab CI templates.

## License

MIT
