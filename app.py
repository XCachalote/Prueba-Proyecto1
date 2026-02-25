from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "audit_app.db"
SECRET_KEY = os.getenv("APP_SECRET", "change-this-secret")
TOKEN_TTL_MINUTES = 60
CATEGORIES = ["network_infrastructure", "software", "hardware"]
SEMAPHORE_THRESHOLDS = {"green": (85, 100), "yellow": (60, 84.99), "red": (0, 59.99)}


def db_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            document_id TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS companies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            legal_name TEXT NOT NULL,
            tax_id TEXT NOT NULL,
            full_address TEXT NOT NULL,
            contact_person TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id INTEGER NOT NULL,
            auditor_id INTEGER NOT NULL,
            audit_date TEXT NOT NULL,
            scope TEXT NOT NULL,
            remote_access_consent_text TEXT NOT NULL,
            remote_access_consent_signed INTEGER NOT NULL,
            limitation_of_liability TEXT NOT NULL,
            auditor_signature TEXT NOT NULL,
            company_representative_signature TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(company_id) REFERENCES companies(id),
            FOREIGN KEY(auditor_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            control_name TEXT NOT NULL,
            score REAL NOT NULL,
            criticality_weight REAL NOT NULL,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(audit_id) REFERENCES audits(id),
            FOREIGN KEY(created_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS report_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id INTEGER NOT NULL,
            version_number INTEGER NOT NULL,
            generated_by INTEGER NOT NULL,
            generated_at TEXT NOT NULL,
            FOREIGN KEY(audit_id) REFERENCES audits(id),
            FOREIGN KEY(generated_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """
    )
    conn.commit()

    if cur.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"] == 0:
        users = [
            ("Administrador Principal", "ADMIN-001", "admin", "Admin#12345", "admin"),
            ("Auditor Demo", "AUD-9001", "auditor", "Audit#12345", "auditor"),
            ("Revisor Demo", "REV-100", "reviewer", "Review#12345", "reviewer"),
        ]
        for full_name, doc, username, pwd, role in users:
            salt = secrets.token_hex(16)
            pwd_hash = hash_password(pwd, salt)
            cur.execute(
                "INSERT INTO users(full_name,document_id,username,password_hash,salt,role,created_at) VALUES (?,?,?,?,?,?,?)",
                (full_name, doc, username, pwd_hash, salt, role, now_iso()),
            )
        conn.commit()
    conn.close()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120000).hex()


def sign_token(payload: dict[str, Any]) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET_KEY.encode(), raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def verify_token(token: str) -> dict[str, Any] | None:
    try:
        raw, sig = token.split(".", 1)
        expected = hmac.new(SECRET_KEY.encode(), raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(base64.urlsafe_b64decode(raw + "==").decode())
        if datetime.fromisoformat(payload["exp"]) < datetime.now(timezone.utc):
            return None
        return payload
    except Exception:
        return None


def parse_json(environ) -> dict[str, Any]:
    length = int(environ.get("CONTENT_LENGTH") or 0)
    body = environ["wsgi.input"].read(length) if length else b"{}"
    return json.loads(body.decode())


def response(start_response, status: HTTPStatus, data: Any, content_type: str = "application/json"):
    body = data if isinstance(data, bytes) else (json.dumps(data).encode() if content_type == "application/json" else str(data).encode())
    start_response(f"{status.value} {status.phrase}", [("Content-Type", content_type), ("Content-Length", str(len(body)))])
    return [body]


def log_access(user_id: int, action: str, endpoint: str):
    conn = db_conn()
    conn.execute(
        "INSERT INTO access_logs(user_id,action,endpoint,created_at) VALUES (?,?,?,?)",
        (user_id, action, endpoint, now_iso()),
    )
    conn.commit()
    conn.close()


def compute_dashboard(conn: sqlite3.Connection, audit_id: int) -> dict[str, Any]:
    rows = conn.execute("SELECT category,score,criticality_weight FROM findings WHERE audit_id=?", (audit_id,)).fetchall()
    sums = {c: {"ws": 0.0, "w": 0.0} for c in CATEGORIES}
    for r in rows:
        sums[r["category"]]["ws"] += r["score"] * r["criticality_weight"]
        sums[r["category"]]["w"] += r["criticality_weight"]
    categories = {c: (round(v["ws"] / v["w"], 2) if v["w"] else None) for c, v in sums.items()}
    scores = [v for v in categories.values() if v is not None]
    agg = round(sum(scores) / len(scores), 2) if scores else 0.0
    risk = "green" if agg >= 85 else "yellow" if agg >= 60 else "red"
    return {
        "audit_id": audit_id,
        "categories": categories,
        "aggregate_score": agg,
        "risk_level": risk,
        "semaphore_thresholds": SEMAPHORE_THRESHOLDS,
        "formula": {
            "category_score": "sum(score_i * criticality_i) / sum(criticality_i)",
            "aggregate_score": "avg(category_score_non_null)",
            "risk": "green >= 85; yellow 60-84.99; red < 60",
        },
    }


def pdf_bytes(lines: list[str]) -> bytes:
    escaped = [line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") for line in lines]
    y = 800
    content = ["BT /F1 10 Tf 50 800 Td"]
    for i, line in enumerate(escaped):
        if i > 0:
            y -= 14
            content.append(f"50 {y} Td")
        content.append(f"({line}) Tj")
    content.append("ET")
    stream = "\n".join(content).encode("latin-1", errors="replace")

    objects = []
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    objects.append(b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n")
    objects.append(b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")
    objects.append(f"5 0 obj << /Length {len(stream)} >> stream\n".encode() + stream + b"\nendstream endobj\n")

    pdf = b"%PDF-1.4\n"
    xref = [0]
    for obj in objects:
        xref.append(len(pdf))
        pdf += obj
    xref_pos = len(pdf)
    pdf += f"xref\n0 {len(objects)+1}\n".encode()
    pdf += b"0000000000 65535 f \n"
    for pos in xref[1:]:
        pdf += f"{pos:010d} 00000 n \n".encode()
    pdf += f"trailer << /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode()
    return pdf


def get_auth_user(environ, roles: list[str] | None = None):
    auth = environ.get("HTTP_AUTHORIZATION", "")
    if not auth.startswith("Bearer "):
        return None
    payload = verify_token(auth.split(" ", 1)[1])
    if not payload:
        return None
    conn = db_conn()
    user = conn.execute("SELECT * FROM users WHERE id=?", (payload["sub"],)).fetchone()
    conn.close()
    if not user:
        return None
    if roles and user["role"] not in roles:
        return "forbidden"
    return user


def app(environ, start_response):
    path = environ.get("PATH_INFO", "")
    method = environ.get("REQUEST_METHOD", "GET")

    if path == "/":
        html = (BASE_DIR / "templates" / "index.html").read_bytes()
        return response(start_response, HTTPStatus.OK, html, "text/html; charset=utf-8")
    if path.startswith("/static/"):
        target = BASE_DIR / path.lstrip("/")
        if target.exists():
            ctype = "text/javascript" if target.suffix == ".js" else "text/css"
            return response(start_response, HTTPStatus.OK, target.read_bytes(), ctype)
        return response(start_response, HTTPStatus.NOT_FOUND, {"error": "Not found"})

    if path == "/api/login" and method == "POST":
        p = parse_json(environ)
        conn = db_conn()
        user = conn.execute("SELECT * FROM users WHERE username=?", (p.get("username", ""),)).fetchone()
        conn.close()
        if not user or hash_password(p.get("password", ""), user["salt"]) != user["password_hash"]:
            return response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "Invalid credentials"})
        token = sign_token({
            "sub": user["id"],
            "role": user["role"],
            "exp": (datetime.now(timezone.utc) + timedelta(minutes=TOKEN_TTL_MINUTES)).isoformat(),
        })
        log_access(user["id"], "LOGIN", path)
        return response(start_response, HTTPStatus.OK, {"token": token, "role": user["role"], "full_name": user["full_name"]})

    if path == "/api/companies" and method == "POST":
        user = get_auth_user(environ, ["admin", "auditor"])
        if user == "forbidden":
            return response(start_response, HTTPStatus.FORBIDDEN, {"error": "Insufficient role"})
        if not user:
            return response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
        p = parse_json(environ)
        conn = db_conn()
        cur = conn.execute(
            "INSERT INTO companies(legal_name,tax_id,full_address,contact_person,created_at) VALUES (?,?,?,?,?)",
            (p["legal_name"], p["tax_id"], p["full_address"], p["contact_person"], now_iso()),
        )
        conn.commit()
        conn.close()
        log_access(user["id"], "CREATE_COMPANY", path)
        return response(start_response, HTTPStatus.CREATED, {"id": cur.lastrowid})

    if path == "/api/audits" and method == "POST":
        user = get_auth_user(environ, ["admin", "auditor"])
        if user == "forbidden":
            return response(start_response, HTTPStatus.FORBIDDEN, {"error": "Insufficient role"})
        if not user:
            return response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
        p = parse_json(environ)
        now = now_iso()
        conn = db_conn()
        cur = conn.execute(
            """INSERT INTO audits(company_id,auditor_id,audit_date,scope,remote_access_consent_text,
            remote_access_consent_signed,limitation_of_liability,auditor_signature,
            company_representative_signature,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                p["company_id"], user["id"], p["audit_date"], p["scope"], p["remote_access_consent_text"],
                1 if p["remote_access_consent_signed"] else 0, p["limitation_of_liability"],
                p["auditor_signature"], p["company_representative_signature"], now, now,
            ),
        )
        conn.commit()
        conn.close()
        log_access(user["id"], "CREATE_AUDIT", path)
        return response(start_response, HTTPStatus.CREATED, {"id": cur.lastrowid})

    if path == "/api/findings" and method == "POST":
        user = get_auth_user(environ, ["admin", "auditor"])
        if user == "forbidden":
            return response(start_response, HTTPStatus.FORBIDDEN, {"error": "Insufficient role"})
        if not user:
            return response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
        p = parse_json(environ)
        try:
            score, weight = float(p["score"]), float(p["criticality_weight"])
            if p["category"] not in CATEGORIES:
                raise ValueError("Invalid category")
            if not (0 <= score <= 100):
                raise ValueError("score must be 0..100")
            if not (1 <= weight <= 5):
                raise ValueError("criticality_weight must be 1..5")
        except (KeyError, ValueError) as e:
            return response(start_response, HTTPStatus.BAD_REQUEST, {"error": str(e)})

        conn = db_conn()
        cur = conn.execute(
            "INSERT INTO findings(audit_id,category,control_name,score,criticality_weight,created_by,created_at) VALUES (?,?,?,?,?,?,?)",
            (p["audit_id"], p["category"], p["control_name"], score, weight, user["id"], now_iso()),
        )
        conn.commit()
        dashboard = compute_dashboard(conn, p["audit_id"])
        conn.close()
        log_access(user["id"], "CREATE_FINDING", path)
        return response(start_response, HTTPStatus.CREATED, {"id": cur.lastrowid, "dashboard": dashboard})

    if path.startswith("/api/dashboard/") and method == "GET":
        user = get_auth_user(environ, ["admin", "auditor", "reviewer"])
        if user == "forbidden":
            return response(start_response, HTTPStatus.FORBIDDEN, {"error": "Insufficient role"})
        if not user:
            return response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
        audit_id = int(path.split("/")[-1])
        conn = db_conn()
        data = compute_dashboard(conn, audit_id)
        conn.close()
        log_access(user["id"], "READ_DASHBOARD", path)
        return response(start_response, HTTPStatus.OK, data)

    if path.startswith("/api/report/") and path.endswith(".pdf") and method == "GET":
        user = get_auth_user(environ, ["admin", "auditor", "reviewer"])
        if user == "forbidden":
            return response(start_response, HTTPStatus.FORBIDDEN, {"error": "Insufficient role"})
        if not user:
            return response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
        audit_id = int(path.split("/")[-1].replace(".pdf", ""))
        conn = db_conn()
        audit = conn.execute("SELECT * FROM audits WHERE id=?", (audit_id,)).fetchone()
        if not audit:
            conn.close()
            return response(start_response, HTTPStatus.NOT_FOUND, {"error": "Audit not found"})
        company = conn.execute("SELECT * FROM companies WHERE id=?", (audit["company_id"],)).fetchone()
        auditor = conn.execute("SELECT * FROM users WHERE id=?", (audit["auditor_id"],)).fetchone()
        v = conn.execute("SELECT COALESCE(MAX(version_number),0)+1 AS nv FROM report_versions WHERE audit_id=?", (audit_id,)).fetchone()["nv"]
        conn.execute(
            "INSERT INTO report_versions(audit_id,version_number,generated_by,generated_at) VALUES (?,?,?,?)",
            (audit_id, v, user["id"], now_iso()),
        )
        conn.commit()
        dashboard = compute_dashboard(conn, audit_id)
        conn.close()

        lines = [
            f"Informe de Auditoria - Version {v}",
            f"Empresa: {company['legal_name']}",
            f"CIF/NIF: {company['tax_id']}",
            f"Direccion: {company['full_address']}",
            f"Persona de contacto: {company['contact_person']}",
            f"Auditor: {auditor['full_name']}",
            f"Documento auditor: {auditor['document_id']}",
            f"Fecha de auditoria: {audit['audit_date']}",
            f"Alcance: {audit['scope']}",
            f"Puntuacion agregada: {dashboard['aggregate_score']}",
            f"Nivel de riesgo: {dashboard['risk_level']}",
            "Consentimiento explicito firmado para acceso remoto:",
            audit["remote_access_consent_text"],
            f"Firmado: {'SI' if audit['remote_access_consent_signed'] else 'NO'}",
            "Limitacion de responsabilidad:",
            audit["limitation_of_liability"],
            f"Firma auditor: {audit['auditor_signature']}",
            f"Firma representante legal: {audit['company_representative_signature']}",
        ]
        pdf = pdf_bytes(lines)
        headers = [
            ("Content-Type", "application/pdf"),
            ("Content-Disposition", f"attachment; filename=audit_{audit_id}_v{v}.pdf"),
            ("Content-Length", str(len(pdf))),
        ]
        start_response("200 OK", headers)
        log_access(user["id"], "GENERATE_PDF", path)
        return [pdf]

    return response(start_response, HTTPStatus.NOT_FOUND, {"error": "Not found"})


if __name__ == "__main__":
    init_db()
    with make_server("0.0.0.0", 5000, app) as httpd:
        print("Running on http://0.0.0.0:5000")
        httpd.serve_forever()
