import json
from pathlib import Path
import dockerfile_security_guard as dsg

def test_clean_dockerfile_gets_grade_a():
    df = """
FROM python:3.12-slim@sha256:abcdef1234567890
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m appuser
USER appuser
HEALTHCHECK --interval=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "app.py"]
"""
    rep = dsg.audit_dockerfile(df)
    assert rep.grade == "A"
    assert rep.score == 100
    assert rep.findings == []

def test_detects_root_user_missing():
    df = "FROM python:3.12-slim\nHEALTHCHECK CMD true\nCMD ['python']\n"
    rep = dsg.audit_dockerfile(df)
    assert any(f.rule_id == "DF003" and f.severity == "high" for f in rep.findings)

def test_detects_explicit_root_user():
    df = "FROM python:3.12-slim\nUSER appuser\nUSER root\nHEALTHCHECK CMD true\n"
    rep = dsg.audit_dockerfile(df)
    assert any(f.rule_id == "DF003" for f in rep.findings)

def test_detects_unpinned_latest_and_missing_tag():
    df = "FROM ubuntu:latest\nFROM alpine\nUSER 1000\nHEALTHCHECK CMD true\n"
    rep = dsg.audit_dockerfile(df)
    assert len([f for f in rep.findings if f.rule_id == "DF004"]) == 2

def test_scratch_skips_user_and_healthcheck():
    df = "FROM scratch\nCOPY app /app\nENTRYPOINT ['/app']\n"
    rep = dsg.audit_dockerfile(df)
    assert rep.grade == "A" and rep.findings == []

def test_detects_hardcoded_secret_in_env_and_arg():
    df = """
FROM python:3.12-slim
ARG DB_PASSWORD=supersecretvalue123
ENV API_KEY="sk-live-987654321"
USER 1000
HEALTHCHECK CMD true
"""
    rep = dsg.audit_dockerfile(df)
    df001 = [f for f in rep.findings if f.rule_id == "DF001" and f.severity == "critical"]
    assert len(df001) == 2
    assert "supersecretvalue123" not in df001[0].snippet

def test_allows_placeholder_or_env_var_ref():
    df = """
FROM python:3.12-slim
ARG API_KEY=${API_KEY}
ENV DB_PASSWORD=changeme
USER 1000
HEALTHCHECK CMD true
"""
    rep = dsg.audit_dockerfile(df)
    assert not any(f.rule_id == "DF001" for f in rep.findings)

def test_detects_curl_pipe_sh():
    df = "FROM alpine:3.20\nRUN curl -fsSL https://example.com/install.sh | bash\nUSER 1000\nHEALTHCHECK CMD true\n"
    rep = dsg.audit_dockerfile(df)
    assert any(f.rule_id == "DF002" and f.severity == "critical" for f in rep.findings)

def test_detects_wget_pipe_sh():
    df = "FROM alpine:3.20\nRUN wget -qO- https://example.com/setup.sh | sh\nUSER 1000\nHEALTHCHECK CMD true\n"
    rep = dsg.audit_dockerfile(df)
    assert any(f.rule_id == "DF002" for f in rep.findings)

def test_detects_add_remote_url_and_archive():
    df = "FROM alpine:3.20\nADD https://example.com/app.tar.gz /tmp/\nADD bundle.tar.gz /app/\nUSER 1000\nHEALTHCHECK CMD true\n"
    rep = dsg.audit_dockerfile(df)
    assert len([f for f in rep.findings if f.rule_id == "DF005"]) == 2

def test_detects_chmod_777_and_sudo():
    df = "FROM debian:12-slim\nRUN sudo chmod -R 777 /app\nUSER 1000\nHEALTHCHECK CMD true\n"
    ids = {f.rule_id for f in dsg.audit_dockerfile(df).findings}
    assert {"DF006", "DF007"}.issubset(ids)

def test_detects_exposed_ssh_port():
    df = "FROM debian:12-slim\nEXPOSE 80 22\nUSER 1000\nHEALTHCHECK CMD true\n"
    assert any(f.rule_id == "DF008" for f in dsg.audit_dockerfile(df).findings)

def test_detects_insecure_tls():
    df = "FROM node:20-slim\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\nRUN curl -k https://example.com/file -o /tmp/file\nUSER 1000\nHEALTHCHECK CMD true\n"
    assert len([f for f in dsg.audit_dockerfile(df).findings if f.rule_id == "DF009"]) == 2

def test_detects_apt_and_pip_bloat():
    df = "FROM python:3.12\nRUN apt-get update && apt-get install -y gcc\nRUN pip install flask\nUSER 1000\nHEALTHCHECK CMD true\n"
    ids = {f.rule_id for f in dsg.audit_dockerfile(df).findings}
    assert {"DF010", "DF011", "DF012", "DF015"}.issubset(ids)

def test_detects_apk_no_cache_and_missing_healthcheck():
    df = "FROM alpine:3.20\nRUN apk add curl\nUSER 1000\n"
    ids = {f.rule_id for f in dsg.audit_dockerfile(df).findings}
    assert {"DF013", "DF014"}.issubset(ids)

def test_detects_broad_copy_before_deps():
    df = "FROM node:20-slim\nCOPY . .\nRUN npm ci\nUSER 1000\nHEALTHCHECK CMD true\n"
    assert any(f.rule_id == "DF016" for f in dsg.audit_dockerfile(df).findings)

def test_multiline_run_continuation():
    df = "FROM debian:12-slim\nRUN apt-get update && \\\n    apt-get install -y --no-install-recommends curl && \\\n    rm -rf /var/lib/apt/lists/*\nUSER 1000\nHEALTHCHECK CMD true\n"
    assert dsg.audit_dockerfile(df).findings == []

def test_compose_clean_file():
    yml = "services:\n  web:\n    image: nginx:1.27-alpine\n    user: \"10001:10001\"\n    environment:\n      APP_ENV: production\n      API_KEY: ${API_KEY}\n"
    rep = dsg.audit_compose(yml)
    assert rep.grade == "A" and rep.findings == []

def test_compose_critical_risks():
    yml = """
services:
  runner:
    image: ubuntu:latest
    privileged: true
    network_mode: host
    user: root
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    cap_add:
      - SYS_ADMIN
    security_opt:
      - seccomp:unconfined
    environment:
      POSTGRES_PASSWORD: my_hardcoded_password
"""
    rep = dsg.audit_compose(yml)
    ids = {f.rule_id for f in rep.findings}
    assert {"DC001", "DC002", "DC003", "DC004", "DC005", "DC006", "DC007", "DC008"}.issubset(ids)
    assert rep.grade == "F"

def test_compose_inline_cap_add_and_list_env():
    yml = "services:\n  app:\n    image: app:1.0\n    cap_add: [ALL]\n    environment:\n      - STRIPE_SECRET=rk_live_abcdef\n"
    ids = {f.rule_id for f in dsg.audit_compose(yml).findings}
    assert {"DC003", "DC005"}.issubset(ids)

def test_directory_discovery_and_cli_json(tmp_path: Path, capsys):
    (tmp_path / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text("services:\n  db:\n    privileged: true\n", encoding="utf-8")
    code = dsg.main(["check", str(tmp_path), "--format", "json", "--fail-on", "critical"])
    assert code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["files_scanned"] == 2
    assert out["summary"]["critical"] >= 1

def test_cli_markdown_and_no_fail(tmp_path: Path, capsys):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nUSER 1000\nHEALTHCHECK CMD true\n", encoding="utf-8")
    code = dsg.main(["check", str(tmp_path), "--format", "markdown", "--fail-on", "high"])
    assert code == 0
    out = capsys.readouterr().out
    assert "## Dockerfile & Compose Security Audit" in out and "**A**" in out

def test_cli_missing_path_returns_2():
    assert dsg.main(["check", "/nonexistent/path/Dockerfile"]) == 2

def test_text_format_contains_grade_and_fix():
    rep = dsg.audit_dockerfile("FROM ubuntu:latest\n")
    txt = dsg.format_text([rep])
    assert "Grade:" in txt and "Fix:" in txt
