"""
app.py - Field Drug Reader Flask server, REST API, PDF reports, and SQLite audit store.

Backwards-compatible with existing pipeline.py (analyze, load_bundle),
calibrate.py thresholds, and existing data/records.db schema.

Pages:
    /            Main dashboard (upload, live camera viewfinder, analysis, results)
    /history     Records dashboard (analytics charts, KPIs, search, date/status filters,
                 pagination, slide-over detail drawer, CSV/JSON export, PDF reports)
    /verify      Record lookup & SHA-256 byte-for-byte integrity verification

API:
    GET  /api/health
    POST /api/test                 (multipart: image, operator)
    GET  /api/records              (?q=&result=&date_from=&date_to=&limit=20&offset=0)
    GET  /api/records/<id>
    GET  /api/records/<id>/report.pdf
    GET  /api/records/export.csv   (?q=&result=&date_from=&date_to=)
    GET  /api/records/export.json  (?q=&result=&date_from=&date_to=)
    POST /api/verify               (multipart: record_id, image)
    GET  /images/<id>
"""
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import textwrap
from datetime import datetime, timezone
from functools import wraps

import cv2
import matplotlib
matplotlib.use("Agg")
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.figure import Figure
from matplotlib.patches import FancyBboxPatch
import numpy as np
from PIL import Image
from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

from calibrate import BLUR_MIN, FIT_ERROR_MAX, GLARE_MAX, MIN_HEIGHT, MIN_WIDTH
from pipeline import analyze, load_bundle

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
IMG_DIR = os.path.join(DATA_DIR, "images")
DB_PATH = os.path.join(DATA_DIR, "records.db")
os.makedirs(IMG_DIR, exist_ok=True)

ALLOWED_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}
ALLOWED_RESULTS = {"Positive", "Negative", "Inconclusive"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

SECRET_KEY_PATH = os.path.join(DATA_DIR, ".secret_key")


def _load_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if os.path.isfile(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH, "r", encoding="utf-8") as fh:
            key = fh.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(SECRET_KEY_PATH, "w", encoding="utf-8") as fh:
        fh.write(key)
    return key


app = Flask(__name__)
app.secret_key = _load_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB upload limit
BUNDLE = load_bundle()

# ---------------- Database & Non-Destructive Migration ----------------------
BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,      -- server clock, UTC, ISO-8601
    operator      TEXT,
    result        TEXT NOT NULL,      -- Positive / Negative / Inconclusive
    confidence    REAL,
    sha256        TEXT NOT NULL,      -- SHA-256 of the ORIGINAL uploaded bytes
    image_path    TEXT NOT NULL,
    notes         TEXT                -- reasons for Inconclusive, if any
);
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    full_name     TEXT,
    created_at    TEXT NOT NULL
);
"""

GENESIS_HASH = "0" * 64

EXTRA_COLUMNS = [
    ("p_positive", "REAL"),
    ("model_name", "TEXT"),
    ("checks_json", "TEXT"),
    ("features_json", "TEXT"),
    ("prev_hash", "TEXT"),
    ("record_hash", "TEXT"),
]


def compute_record_hash(prev_hash: str, rid: int, ts: str, operator: str, result: str, img_sha256: str) -> str:
    payload = f"{prev_hash}|{rid}|{ts}|{operator or ''}|{result}|{img_sha256}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(BASE_SCHEMA)
    existing = {row[1] for row in conn.execute("PRAGMA table_info(records)").fetchall()}
    for col, col_type in EXTRA_COLUMNS:
        if col not in existing:
            conn.execute(f"ALTER TABLE records ADD COLUMN {col} {col_type}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_records_result ON records(result)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_records_sha256 ON records(sha256)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_records_timestamp ON records(timestamp)")
    missing = conn.execute("SELECT COUNT(*) FROM records WHERE record_hash IS NULL OR record_hash = ''").fetchone()[0]
    if missing > 0:
        rows = conn.execute("SELECT id, timestamp, operator, result, sha256 FROM records ORDER BY id ASC").fetchall()
        prev = GENESIS_HASH
        for r in rows:
            rhash = compute_record_hash(prev, r[0], r[1], r[2] or "", r[3], r[4])
            conn.execute("UPDATE records SET prev_hash=?, record_hash=? WHERE id=?", (prev, rhash, r[0]))
            prev = rhash
    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count == 0:
        now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for uname, fname, pwd in [
            ("faiza", "Faiza Banu", "demo1234"),
            ("bhoomika", "Bhoomika S", "demo1234"),
        ]:
            conn.execute(
                "INSERT OR IGNORE INTO users (username, password_hash, full_name, created_at) VALUES (?, ?, ?, ?)",
                (uname, generate_password_hash(pwd), fname, now_utc),
            )
    conn.commit()


def db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        ensure_schema(conn)
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------------- Helpers ---------------------------------------------------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_ext(filename: str) -> str:
    ext = os.path.splitext(filename or "")[1].lower()
    return ext if ext in ALLOWED_EXTS else ".jpg"


def is_valid_image_bytes(raw: bytes) -> bool:
    if not raw or len(raw) < 12:
        return False
    arr = np.frombuffer(raw, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    return img is not None and img.size > 0


def parse_json_field(val):
    if not val:
        return None
    try:
        return json.loads(val)
    except (TypeError, ValueError):
        return None


def build_quality_checks(checks: dict) -> list:
    """
    Convert calibrate.py's raw `checks` dictionary into deterministic
    PASS/FAIL objects grounded in the actual thresholds from calibrate.py.
    """
    if not checks:
        return []

    items = []

    if "resolution_ok" in checks:
        passed = bool(checks["resolution_ok"])
        items.append({
            "key": "resolution_ok",
            "label": "Resolution",
            "value": "OK" if passed else "Too small",
            "threshold": f"≥ {MIN_WIDTH}×{MIN_HEIGHT}",
            "passed": passed,
            "hint": "Good input resolution." if passed else f"Capture at least {MIN_WIDTH}×{MIN_HEIGHT} px.",
        })

    if "markers_found" in checks:
        m = int(checks["markers_found"])
        passed = m >= 4
        items.append({
            "key": "markers_found",
            "label": "Corner Markers",
            "value": f"{m} / 4",
            "threshold": "4 / 4 visible",
            "passed": passed,
            "hint": "All ArUco corners detected." if passed else "Keep all 4 black corner markers unblocked inside the frame.",
        })

    if "sharpness" in checks:
        s = float(checks["sharpness"])
        passed = s >= BLUR_MIN
        items.append({
            "key": "sharpness",
            "label": "Sharpness",
            "value": f"{s:.1f}",
            "threshold": f"≥ {BLUR_MIN:.0f}",
            "passed": passed,
            "hint": "Image is crisp." if passed else "Hold phone steady and tap to focus on the card.",
        })

    if "glare_fraction" in checks:
        gf = float(checks["glare_fraction"])
        passed = gf <= GLARE_MAX
        items.append({
            "key": "glare_fraction",
            "label": "Pad Glare",
            "value": f"{gf * 100:.1f}%",
            "threshold": f"≤ {GLARE_MAX * 100:.0f}%",
            "passed": passed,
            "hint": "No glare on test pad." if passed else "Tilt slightly or move away from direct flash/overhead lamp.",
        })

    if "color_fit_error" in checks:
        fe = float(checks["color_fit_error"])
        passed = fe <= FIT_ERROR_MAX
        items.append({
            "key": "color_fit_error",
            "label": "Colour Patch Fit",
            "value": f"{fe:.4f}",
            "threshold": f"≤ {FIT_ERROR_MAX:.2f}",
            "passed": passed,
            "hint": "Colour matrix calibrated cleanly." if passed else "Keep all 6 colour patches evenly lit and unshadowed.",
        })

    # Include any custom/extra keys without losing information
    known = {"resolution_ok", "markers_found", "sharpness", "glare_fraction", "color_fit_error"}
    for k, v in checks.items():
        if k not in known:
            items.append({
                "key": k,
                "label": k.replace("_", " ").title(),
                "value": str(v),
                "threshold": "–",
                "passed": True,
                "hint": "",
            })

    return items


def serialize_record(row: sqlite3.Row, include_details: bool = False) -> dict:
    item = {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "operator": row["operator"] or "",
        "result": row["result"],
        "confidence": row["confidence"],
        "sha256": row["sha256"],
        "notes": row["notes"] or "",
        "image_url": f"/images/{row['id']}",
        "report_url": f"/api/records/{row['id']}/report.pdf",
    }
    if include_details:
        checks = parse_json_field(row["checks_json"]) or {}
        item["p_positive"] = row["p_positive"]
        item["model_name"] = row["model_name"] or ""
        item["checks"] = checks
        item["quality_checks"] = build_quality_checks(checks)
        item["features"] = parse_json_field(row["features_json"]) or {}
    return item


def build_record_filters(q_raw: str, result_raw: str, date_from: str = "", date_to: str = ""):
    clauses = []
    params = []

    q = (q_raw or "").strip()
    if q:
        like = f"%{q}%"
        clauses.append(
            "(CAST(id AS TEXT) LIKE ? OR operator LIKE ? OR timestamp LIKE ? OR sha256 LIKE ? OR notes LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    result = (result_raw or "").strip()
    if result in ALLOWED_RESULTS:
        clauses.append("result = ?")
        params.append(result)

    df = (date_from or "").strip()
    if DATE_RE.match(df):
        clauses.append("substr(timestamp, 1, 10) >= ?")
        params.append(df)

    dt = (date_to or "").strip()
    if DATE_RE.match(dt):
        clauses.append("substr(timestamp, 1, 10) <= ?")
        params.append(dt)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where_sql, params


def model_context() -> dict:
    return {
        "model_ready": BUNDLE is not None,
        "model_name": BUNDLE["model_name"] if BUNDLE else None,
        "model_n_images": BUNDLE.get("n_images") if BUNDLE else None,
        "model_trained_on": BUNDLE.get("trained_on") if BUNDLE else None,
        "model_tau": BUNDLE.get("tau") if BUNDLE else None,
    }


def resolve_image_path(rel_path: str) -> str:
    abs_path = os.path.abspath(os.path.join(BASE, rel_path))
    img_root = os.path.abspath(IMG_DIR)
    if os.path.commonpath([abs_path, img_root]) != img_root:
        abort(403)
    return abs_path


def generate_pdf_report(rec: dict, abs_image_path: str) -> bytes:
    """
    Generate a clean single-page A4 chain-of-custody PDF report using Matplotlib PdfPages.
    Zero extra dependencies beyond Pillow + Matplotlib (already in requirements.txt).
    """
    fig = Figure(figsize=(8.27, 11.69), dpi=150)  # A4 portrait
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 140)
    ax.axis("off")
    fig.patch.set_facecolor("#ffffff")

    # Header bar
    ax.add_patch(FancyBboxPatch((0, 126), 100, 14, boxstyle="square,pad=0", facecolor="#0b1929", edgecolor="none"))
    ax.text(5, 134.5, "FIELD DRUG READER", color="#ffffff", fontsize=16, fontweight="bold", va="center")
    ax.text(5, 129.8, "Presumptive Screening Report  ·  140×90 mm Reference Card", color="#9cb3c9", fontsize=9, va="center")
    ax.text(95, 133.2, f"RECORD #{rec['id']}", color="#5eead4", fontsize=12, fontweight="bold", ha="right", va="center")
    ax.text(95, 129.5, rec["timestamp"].replace("T", " ").replace("+00:00", " UTC"), color="#d6e4f0", fontsize=8.5, ha="right", va="center")

    # Verdict banner
    res = rec["result"]
    banner_colors = {
        "Positive": ("#b91c1c", "#fef2f2", "#991b1b"),
        "Negative": ("#0d9488", "#e6f7f5", "#0f766e"),
        "Inconclusive": ("#d97706", "#fffbeb", "#92400e"),
    }
    solid, soft, dark = banner_colors.get(res, ("#475569", "#f1f5f9", "#1e293b"))
    ax.add_patch(FancyBboxPatch((5, 110), 90, 12, boxstyle="round,pad=0.3,rounding_size=1.8", facecolor=solid, edgecolor="none"))
    ax.text(9, 118.2, "SCREENING RESULT", color="#e2e8f0", fontsize=8, fontweight="bold", va="center")
    ax.text(9, 113.5, res.upper(), color="#ffffff", fontsize=20, fontweight="bold", va="center")

    conf = rec.get("confidence")
    conf_str = "–" if conf is None else f"{conf * 100:.1f}%"
    ax.text(91, 117.5, "CONFIDENCE", color="#e2e8f0", fontsize=7.5, fontweight="bold", ha="right", va="center")
    ax.text(91, 113.5, conf_str, color="#ffffff", fontsize=17, fontweight="bold", ha="right", va="center")

    # Left column: metadata table
    ax.text(5, 104.5, "CHAIN OF CUSTODY & METADATA", color="#0f1f30", fontsize=9.5, fontweight="bold")
    ax.plot([5, 50], [103.3, 103.3], color="#dce3ec", linewidth=1)

    p_pos = rec.get("p_positive")
    meta_rows = [
        ("Record ID", f"#{rec['id']}"),
        ("Timestamp (UTC)", rec["timestamp"].replace("T", " ").replace("+00:00", " UTC")),
        ("Operator", rec["operator"] or "Not provided"),
        ("Classifier", rec.get("model_name") or "–"),
        ("P(Positive)", "–" if p_pos is None else f"{p_pos * 100:.1f}%"),
    ]
    y = 99.5
    for k, v in meta_rows:
        ax.text(5, y, k, color="#526375", fontsize=8.5, fontweight="bold", va="center")
        ax.text(23, y, v, color="#0f1f30", fontsize=8.5, va="center")
        ax.plot([5, 50], [y - 2.1, y - 2.1], color="#edf1f5", linewidth=0.7)
        y -= 4.8

    # Right column: original photo
    ax.text(54, 104.5, "ORIGINAL UPLOADED PHOTO", color="#0f1f30", fontsize=9.5, fontweight="bold")
    ax.plot([54, 95], [103.3, 103.3], color="#dce3ec", linewidth=1)
    if os.path.isfile(abs_image_path):
        try:
            pil_img = Image.open(abs_image_path).convert("RGB")
            pil_img.thumbnail((900, 700))
            img_ax = fig.add_axes([0.54, 0.54, 0.41, 0.19])
            img_ax.imshow(np.asarray(pil_img))
            img_ax.set_xticks([])
            img_ax.set_yticks([])
            for sp in img_ax.spines.values():
                sp.set_edgecolor("#c2cedb")
                sp.set_linewidth(0.9)
        except Exception:
            ax.text(74.5, 88, "Image preview unavailable", color="#7c8d9e", fontsize=8.5, ha="center")

    # SHA-256 Fingerprint box
    ax.add_patch(FancyBboxPatch((5, 64), 90, 9, boxstyle="round,pad=0.2,rounding_size=1.2", facecolor="#f5f8fb", edgecolor="#c2cedb", linewidth=0.8))
    ax.text(7.5, 70.3, "SHA-256 FINGERPRINT (ORIGINAL UPLOADED BYTES)", color="#526375", fontsize=7.5, fontweight="bold")
    ax.text(7.5, 66.8, rec["sha256"], color="#0b1929", fontsize=8.2, family="monospace")

    # Quality checks table
    ax.text(5, 58.8, "CALIBRATION & IMAGE QUALITY CHECKS", color="#0f1f30", fontsize=9.5, fontweight="bold")
    ax.plot([5, 95], [57.6, 57.6], color="#dce3ec", linewidth=1)

    qchecks = rec.get("quality_checks") or []
    if qchecks:
        y = 54.0
        for hdr, xpos in [("CHECK", 5), ("MEASURED", 28), ("THRESHOLD", 44), ("STATUS", 62), ("NOTE", 72)]:
            ax.text(xpos, y, hdr, color="#526375", fontsize=7.2, fontweight="bold")
        y -= 1.8
        ax.plot([5, 95], [y, y], color="#dce3ec", linewidth=0.8)
        y -= 3.5
        for qc in qchecks[:6]:
            passed = qc["passed"]
            bg = "#f0fdf9" if passed else "#fef2f2"
            fg = "#0f766e" if passed else "#991b1b"
            ax.add_patch(FancyBboxPatch((5, y - 2.0), 90, 4.4, boxstyle="square,pad=0", facecolor=bg, edgecolor="none"))
            ax.text(5.8, y + 0.1, qc["label"], color="#0f1f30", fontsize=8, fontweight="bold", va="center")
            ax.text(28, y + 0.1, str(qc["value"]), color="#0f1f30", fontsize=8, va="center")
            ax.text(44, y + 0.1, str(qc["threshold"]), color="#526375", fontsize=7.8, va="center")
            ax.text(62, y + 0.1, "PASS" if passed else "FAIL", color=fg, fontsize=7.8, fontweight="bold", va="center")
            hint = textwrap.shorten(qc.get("hint", ""), width=30, placeholder="…")
            ax.text(72, y + 0.1, hint, color="#526375", fontsize=7, va="center")
            y -= 5.2
    else:
        ax.text(5, 52.5, "Detailed calibration metrics were not recorded for this legacy entry.", color="#7c8d9e", fontsize=8.5)

    # Notes box
    if rec.get("notes"):
        ax.add_patch(FancyBboxPatch((5, 16), 90, 8.5, boxstyle="round,pad=0.2,rounding_size=1.2", facecolor=soft, edgecolor=solid, linewidth=0.7))
        ax.text(7.5, 22.0, "DETECTED ISSUES / NOTES", color=dark, fontsize=7.5, fontweight="bold")
        wrapped = textwrap.fill(rec["notes"], width=95)
        ax.text(7.5, 19.6, wrapped, color=dark, fontsize=7.6, va="top")

    # Disclaimer footer
    ax.plot([5, 95], [10.5, 10.5], color="#dce3ec", linewidth=0.8)
    ax.text(
        50,
        7.0,
        "DISCLAIMER: Presumptive screening aid only — NOT a confirmatory or forensic test.\n"
        "Re-verify file authenticity anytime at /verify using the SHA-256 fingerprint above.",
        color="#526375",
        fontsize=7.5,
        ha="center",
        va="center",
    )
    gen_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ax.text(50, 2.8, f"Generated by Field Drug Reader  ·  {gen_ts}", color="#94a3b8", fontsize=6.8, ha="center")

    buf = io.BytesIO()
    with PdfPages(buf) as pdf:
        pdf.savefig(fig)
    return buf.getvalue()


# ---------------- Error Handlers --------------------------------------------
@app.errorhandler(RequestEntityTooLarge)
def handle_too_large(_err):
    if request.path.startswith("/api/"):
        return jsonify(error="Image exceeds the 10 MB upload limit."), 413
    return render_template("index.html", **model_context()), 413


# ---------------- Auth Helpers & Routes -------------------------------------
@app.context_processor
def inject_auth():
    return {
        "current_operator": session.get("operator"),
        "current_operator_name": session.get("operator_name"),
    }


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("operator"):
            if request.path.startswith("/api/"):
                return jsonify(error="Authentication required. Please sign in first."), 401
            return redirect(url_for("login_page", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def _safe_next_url(target: str) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("index")


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "GET":
        if session.get("operator"):
            return redirect(url_for("index"))
        return render_template("login.html", mode="login", next_url=request.args.get("next", ""))

    username = (request.form.get("username") or "").strip()[:40]
    password = request.form.get("password") or ""
    next_url = request.form.get("next", "")
    if not username or not password:
        return render_template("login.html", mode="login", error="Enter both username and password.", username=username, next_url=next_url), 400

    row = db().execute("SELECT username, password_hash, full_name FROM users WHERE username=?", (username,)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        return render_template("login.html", mode="login", error="Invalid username or password.", username=username, next_url=next_url), 401

    session["operator"] = row["username"]
    session["operator_name"] = row["full_name"] or row["username"]
    return redirect(_safe_next_url(next_url))


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if request.method == "GET":
        if session.get("operator"):
            return redirect(url_for("index"))
        return render_template("login.html", mode="register", next_url=request.args.get("next", ""))

    username = (request.form.get("username") or "").strip()[:40]
    full_name = (request.form.get("full_name") or "").strip()[:80]
    password = request.form.get("password") or ""
    next_url = request.form.get("next", "")

    if not username or len(username) < 2:
        return render_template("login.html", mode="register", error="Username must be at least 2 characters.", username=username, full_name=full_name, next_url=next_url), 400
    if len(password) < 4:
        return render_template("login.html", mode="register", error="Password must be at least 4 characters.", username=username, full_name=full_name, next_url=next_url), 400

    conn = db()
    exists = conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
    if exists:
        return render_template("login.html", mode="register", error="That operator ID is already registered.", username=username, full_name=full_name, next_url=next_url), 409

    now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO users (username, password_hash, full_name, created_at) VALUES (?, ?, ?, ?)",
        (username, generate_password_hash(password), full_name or username, now_utc),
    )
    conn.commit()
    session["operator"] = username
    session["operator_name"] = full_name or username
    return redirect(_safe_next_url(next_url))


@app.post("/logout")
def logout_action():
    session.clear()
    return redirect(url_for("login_page"))


# ---------------- Pages -----------------------------------------------------
@app.route("/")
@login_required
def index():
    return render_template("index.html", **model_context())


@app.route("/history")
@login_required
def history():
    return render_template("history.html", **model_context())


@app.route("/verify")
@login_required
def verify_page():
    preset_id = request.args.get("id", type=int)
    return render_template("verify.html", preset_id=preset_id, **model_context())


@app.route("/images/<int:rid>")
@login_required
def image(rid: int):
    row = db().execute("SELECT image_path FROM records WHERE id=?", (rid,)).fetchone()
    if row is None or not row["image_path"]:
        abort(404)
    abs_path = resolve_image_path(row["image_path"])
    if not os.path.isfile(abs_path):
        abort(404)
    return send_file(abs_path)


# ---------------- API -------------------------------------------------------
@app.get("/api/health")
def api_health():
    total = db().execute("SELECT COUNT(*) FROM records").fetchone()[0]
    ctx = model_context()
    ctx["record_count"] = total
    ctx["status"] = "ok" if ctx["model_ready"] else "model_missing"
    return jsonify(ctx)


@app.post("/api/test")
@login_required
def api_test():
    if BUNDLE is None:
        return jsonify(error="No trained model found. Run python train.py first, then restart the server."), 503

    f = request.files.get("image")
    if f is None or f.filename == "":
        return jsonify(error="Please select or capture a photo before running analysis."), 400

    raw = f.read()
    if not is_valid_image_bytes(raw):
        return jsonify(error="The uploaded file could not be decoded as a valid image. Use JPG, PNG, or WebP."), 400

    operator = (session.get("operator") or "").strip()[:80]
    if not operator:
        return jsonify(error="Authentication required. Please sign in first."), 401
    digest = sha256_hex(raw)
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")

    try:
        out = analyze(raw, BUNDLE)
    except Exception as exc:
        app.logger.exception("Analysis failed")
        return jsonify(error=f"Analysis failed unexpectedly: {exc}"), 500

    problems = list(out.get("problems") or [])
    checks = out.get("checks") or {}
    quality_checks = build_quality_checks(checks)
    features = out.get("features") or {}
    notes = "; ".join(problems)
    ext = safe_ext(f.filename)

    conn = db()
    last_row = conn.execute("SELECT record_hash FROM records ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last_row["record_hash"] if (last_row and last_row["record_hash"]) else GENESIS_HASH
    cur = conn.execute(
        """
        INSERT INTO records (
            timestamp, operator, result, confidence, sha256, image_path, notes,
            p_positive, model_name, checks_json, features_json, prev_hash, record_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts,
            operator,
            out["result"],
            out["confidence"],
            digest,
            "",
            notes,
            out.get("p_positive"),
            BUNDLE.get("model_name"),
            json.dumps(checks) if checks else None,
            json.dumps(features) if features else None,
            prev_hash,
            "",
        ),
    )
    rid = cur.lastrowid
    record_hash = compute_record_hash(prev_hash, rid, ts, operator, out["result"], digest)
    rel_path = os.path.join("data", "images", f"{rid:06d}{ext}")
    abs_path = resolve_image_path(rel_path)

    with open(abs_path, "wb") as fh:
        fh.write(raw)

    conn.execute("UPDATE records SET image_path=?, record_hash=? WHERE id=?", (rel_path, record_hash, rid))
    conn.commit()

    preview = None
    corrected = out.get("card_corrected")
    if corrected is not None:
        try:
            small = cv2.resize(corrected, (700, 450))
            ok, buf = cv2.imencode(
                ".jpg",
                cv2.cvtColor(small, cv2.COLOR_RGB2BGR),
                [cv2.IMWRITE_JPEG_QUALITY, 88],
            )
            if ok:
                preview = "data:image/jpeg;base64," + base64.b64encode(buf).decode()
        except Exception:
            preview = None

    return jsonify(
        id=rid,
        timestamp=ts,
        operator=operator,
        sha256=digest,
        result=out["result"],
        confidence=out["confidence"],
        p_positive=out.get("p_positive"),
        tau=BUNDLE.get("tau"),
        model_name=BUNDLE.get("model_name"),
        checks=checks,
        quality_checks=quality_checks,
        problems=problems,
        features=features,
        preview=preview,
        image_url=f"/images/{rid}",
        report_url=f"/api/records/{rid}/report.pdf",
    )


@app.get("/api/records")
@login_required
def api_records():
    q = request.args.get("q", "")
    result = request.args.get("result", "")
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    limit = min(max(request.args.get("limit", default=20, type=int) or 20, 1), 500)
    offset = max(request.args.get("offset", default=0, type=int) or 0, 0)

    conn = db()
    where_sql, params = build_record_filters(q, result, date_from, date_to)

    rows = conn.execute(
        f"""
        SELECT id, timestamp, operator, result, confidence, sha256, notes
        FROM records {where_sql}
        ORDER BY id DESC LIMIT ? OFFSET ?
        """,
        (*params, limit, offset),
    ).fetchall()

    counts_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN result = 'Positive' THEN 1 ELSE 0 END) AS positive,
            SUM(CASE WHEN result = 'Negative' THEN 1 ELSE 0 END) AS negative,
            SUM(CASE WHEN result = 'Inconclusive' THEN 1 ELSE 0 END) AS inconclusive
        FROM records
        """
    ).fetchone()

    daily_rows = conn.execute(
        """
        SELECT substr(timestamp, 1, 10) AS day, COUNT(*) AS count
        FROM records
        GROUP BY day
        ORDER BY day DESC
        LIMIT 14
        """
    ).fetchall()
    daily = [{"date": r["day"], "count": r["count"]} for r in reversed(daily_rows)]

    filtered_total = conn.execute(
        f"SELECT COUNT(*) FROM records {where_sql}",
        params,
    ).fetchone()[0]

    return jsonify(
        records=[serialize_record(r) for r in rows],
        filtered_total=filtered_total,
        limit=limit,
        offset=offset,
        summary={
            "total": counts_row["total"] or 0,
            "positive": counts_row["positive"] or 0,
            "negative": counts_row["negative"] or 0,
            "inconclusive": counts_row["inconclusive"] or 0,
        },
        daily=daily,
    )


@app.get("/api/records/<int:rid>")
@login_required
def api_record_detail(rid: int):
    row = db().execute("SELECT * FROM records WHERE id=?", (rid,)).fetchone()
    if row is None:
        return jsonify(error=f"No record found with ID {rid}."), 404
    return jsonify(serialize_record(row, include_details=True))


@app.get("/api/records/<int:rid>/report.pdf")
@login_required
def api_record_pdf(rid: int):
    row = db().execute("SELECT * FROM records WHERE id=?", (rid,)).fetchone()
    if row is None:
        abort(404)
    rec = serialize_record(row, include_details=True)
    abs_img = resolve_image_path(row["image_path"]) if row["image_path"] else ""
    pdf_bytes = generate_pdf_report(rec, abs_img)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="field-drug-report-{rid:06d}.pdf"'},
    )


@app.get("/api/records/export.csv")
@login_required
def api_export_csv():
    q = request.args.get("q", "")
    result = request.args.get("result", "")
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    where_sql, params = build_record_filters(q, result, date_from, date_to)
    rows = db().execute(
        f"""
        SELECT id, timestamp, operator, result, confidence, p_positive, model_name, sha256, notes
        FROM records {where_sql}
        ORDER BY id DESC
        """,
        params,
    ).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["ID", "Timestamp (UTC)", "Operator", "Result", "Confidence", "P(Positive)", "Model", "SHA-256", "Notes"]
    )
    for r in rows:
        writer.writerow([
            r["id"],
            r["timestamp"],
            r["operator"] or "",
            r["result"],
            "" if r["confidence"] is None else f"{r['confidence']:.3f}",
            "" if r["p_positive"] is None else f"{r['p_positive']:.3f}",
            r["model_name"] or "",
            r["sha256"],
            r["notes"] or "",
        ])

    filename = f"field-drug-records-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%SZ')}.csv"
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/records/export.json")
@login_required
def api_export_json():
    q = request.args.get("q", "")
    result = request.args.get("result", "")
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    where_sql, params = build_record_filters(q, result, date_from, date_to)
    rows = db().execute(
        f"SELECT * FROM records {where_sql} ORDER BY id DESC",
        params,
    ).fetchall()

    payload = {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "count": len(rows),
        "records": [serialize_record(r, include_details=True) for r in rows],
    }
    filename = f"field-drug-records-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%SZ')}.json"
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/verify")
@login_required
def api_verify():
    rid = request.form.get("record_id", type=int)
    f = request.files.get("image")
    if rid is None or rid < 1 or f is None or f.filename == "":
        return jsonify(error="Please enter a valid record ID and select an image file."), 400

    row = db().execute(
        "SELECT id, sha256, timestamp, operator, result, confidence, model_name, notes FROM records WHERE id=?",
        (rid,),
    ).fetchone()
    if row is None:
        return jsonify(error=f"No record found with ID {rid}."), 404

    uploaded_bytes = f.read()
    if not uploaded_bytes:
        return jsonify(error="The uploaded file is empty."), 400

    new_hash = sha256_hex(uploaded_bytes)
    matched = hmac.compare_digest(new_hash, row["sha256"])

    return jsonify(
        record_id=row["id"],
        stored_hash=row["sha256"],
        uploaded_hash=new_hash,
        match=matched,
        recorded_at=row["timestamp"],
        operator=row["operator"] or "",
        result=row["result"],
        confidence=row["confidence"],
        model_name=row["model_name"] or "",
        notes=row["notes"] or "",
        file_size=len(uploaded_bytes),
        image_url=f"/images/{row['id']}",
        report_url=f"/api/records/{row['id']}/report.pdf",
    )


@app.get("/api/chain/verify")
@login_required
def api_chain_verify():
    rows = db().execute(
        "SELECT id, timestamp, operator, result, sha256, prev_hash, record_hash FROM records ORDER BY id ASC"
    ).fetchall()
    prev = GENESIS_HASH
    for r in rows:
        stored_prev = r["prev_hash"] or ""
        stored_hash = r["record_hash"] or ""
        if not hmac.compare_digest(stored_prev, prev):
            return jsonify(valid=False, total=len(rows), broken_at=r["id"], reason="prev_hash mismatch")
        expected = compute_record_hash(prev, r["id"], r["timestamp"], r["operator"] or "", r["result"], r["sha256"])
        if not hmac.compare_digest(stored_hash, expected):
            return jsonify(valid=False, total=len(rows), broken_at=r["id"], reason="record_hash mismatch")
        prev = expected
    return jsonify(valid=True, total=len(rows), head_hash=prev)


if __name__ == "__main__":
    with app.app_context():
        db()
    if BUNDLE is None:
        print("WARNING: models/model.joblib not found - run  python train.py  first.")
    else:
        print(
            "Loaded model: %s (trained on %s, %d images)"
            % (BUNDLE["model_name"], BUNDLE["trained_on"], BUNDLE["n_images"])
        )
    app.run(host="0.0.0.0", port=5000, debug=False)
