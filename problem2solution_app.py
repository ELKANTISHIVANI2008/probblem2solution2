#!/usr/bin/env python3
"""
Problem2Solution — Single-File Zero-Dependency Python Web Application
Tagline: Every Problem Deserves a Solution.

Runs using ONLY the Python 3 Standard Library (no pip install required):
    python3 problem2solution_app.py

Optional environment variables:
    PORT=8000          Port to listen on (default: 8000)
    HOST=127.0.0.1     Host interface to bind (default: 127.0.0.1)
"""

from __future__ import annotations

import base64
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import html
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import mimetypes
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import urllib.parse

# ---------------------------------------------------------------------------
# Paths & Configuration (100% Portable & Self-Contained)
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "p2s_data"
UPLOAD_DIR = DATA_DIR / "uploads"
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "problem2solution_single.db"
SECRET_FILE = DATA_DIR / ".secret_key"

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB per uploaded image
SESSION_COOKIE = "p2s_sid"

CATEGORIES = [
    ("Agriculture", "🌱", "Smart farming, crop health, irrigation, soil analytics, and rural supply chains."),
    ("Education", "🎓", "Accessible learning tools, campus productivity, skill gaps, and STEM aids."),
    ("Healthcare", "🩺", "Telemedicine, preventive care, diagnostics, mental wellness, and clinic workflows."),
    ("Technology", "💻", "AI/ML systems, cybersecurity, automation, open-source tools, and digital infrastructure."),
    ("Environment", "🌍", "Waste recycling, clean energy, air/water monitoring, and climate resilience."),
    ("Transportation", "🚌", "Traffic optimization, EV charging, last-mile transit, and road safety."),
    ("Household Problems", "🏠", "Smart home utilities, water conservation, energy bills, and daily living hacks."),
    ("Social Issues", "🤝", "Civic inclusion, accessibility, women's safety, financial literacy, and community aid."),
    ("Others", "✨", "Cross-disciplinary ideas, campus innovation, and emerging real-world challenges."),
]
CATEGORY_NAMES = [c[0] for c in CATEGORIES]
CATEGORY_EMOJIS = {name: emoji for name, emoji, _ in CATEGORIES}
ACCOUNT_TYPES = ["Student", "Public User", "Innovator"]

WELCOME_BOT_MSG = (
    "Hello! Welcome to Problem2Solution. I'm SolutionBot. "
    "Tell me your problem, and let's explore possible solutions together!"
)

SUGGESTED_QUESTIONS = [
    "Suggest BTech AIML student project ideas",
    "Help me write a clear problem statement",
    "Recommend a category for my problem",
    "How can farmers detect crop disease early?",
    "How does Problem2Solution work?",
    "Guide me to build an MVP solution",
]


def _get_secret_key() -> bytes:
    env_val = os.environ.get("P2S_SECRET_KEY")
    if env_val:
        return env_val.encode("utf-8")
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text(encoding="utf-8").strip().encode("utf-8")
    key = secrets.token_hex(32)
    SECRET_FILE.write_text(key, encoding="utf-8")
    return key.encode("utf-8")


SECRET_KEY = _get_secret_key()


# ---------------------------------------------------------------------------
# Security: PBKDF2 Password Hashing & Signed Session Cookies
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt, digest = stored.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
        return hmac.compare_digest(candidate, digest)
    except Exception:
        return False


def sign_session(user_id: int) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"uid": user_id}).encode("utf-8")).decode("ascii")
    sig = hmac.new(SECRET_KEY, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session(token: str) -> int | None:
    try:
        payload, sig = token.rsplit(".", 1)
        expected = hmac.new(SECRET_KEY, payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8"))
        return int(data["uid"])
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SQLite Database & Realistic Initial Seed Data
# ---------------------------------------------------------------------------
def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def utc_iso(hours_ago: int = 0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return dt.replace(tzinfo=None).isoformat(timespec="seconds")


def timeago(iso_str: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_str)
    except Exception:
        return iso_str
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    secs = max(0, int((now - dt).total_seconds()))
    if secs < 60:
        return "Just now"
    mins = secs // 60
    if mins < 60:
        return f"{mins}m ago"
    hrs = mins // 60
    if hrs < 24:
        return f"{hrs}h ago"
    days = hrs // 24
    if days < 30:
        return f"{days}d ago"
    return dt.strftime("%b %d, %Y")


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                account_type TEXT NOT NULL DEFAULT 'Student',
                is_owner INTEGER NOT NULL DEFAULT 0,
                bio TEXT DEFAULT 'Passionate problem solver collaborating on Problem2Solution.',
                location TEXT DEFAULT 'India',
                avatar_url TEXT DEFAULT '',
                points INTEGER NOT NULL DEFAULT 50,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS problems (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                location TEXT DEFAULT '',
                image_urls TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Open',
                views INTEGER NOT NULL DEFAULT 1,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS solutions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                image_urls TEXT DEFAULT '',
                is_accepted INTEGER NOT NULL DEFAULT 0,
                problem_id INTEGER NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                content TEXT NOT NULL,
                problem_id INTEGER NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS problem_likes (
                problem_id INTEGER NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                PRIMARY KEY (problem_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS solution_upvotes (
                solution_id INTEGER NOT NULL REFERENCES solutions(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                PRIMARY KEY (solution_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                notif_type TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                link_url TEXT DEFAULT '/home',
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            """
        )

        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count > 0:
            return

        users = [
            ("Narender Reddy (Owner)", "owner@problem2solution.in", hash_password("Owner@123"), "Innovator", 1,
             "Platform Founder & BTech CSE (AIML) Innovator managing Problem2Solution.", "Hyderabad, India", "", 420, utc_iso(360)),
            ("Aarav Sharma", "student@problem2solution.in", hash_password("Student@123"), "Student", 0,
             "BTech CSE AIML undergrad building computer vision & NLP tools for social impact.", "Bengaluru, India", "", 210, utc_iso(300)),
            ("Priya Nair", "innovator@problem2solution.in", hash_password("Innovator@123"), "Innovator", 0,
             "Full-stack AI engineer focused on AgriTech, clean energy, and rural healthcare.", "Pune, India", "", 315, utc_iso(280)),
            ("Ramesh Verma", "citizen@problem2solution.in", hash_password("Citizen@123"), "Public User", 0,
             "Community volunteer and farmer sharing real grassroots challenges.", "Warangal, India", "", 130, utc_iso(250)),
        ]
        conn.executemany(
            """INSERT INTO users (name, email, password_hash, account_type, is_owner, bio, location, avatar_url, points, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            users,
        )

        uid_owner, uid_student, uid_innovator, uid_public = 1, 2, 3, 4

        problems = [
            ("Early Detection of Tomato Leaf Blight for Smallholder Farmers",
             "Smallholder farmers often notice fungal leaf blight only after 40% of the crop is damaged. Lab testing centers are 30+ km away. We need an offline-capable mobile tool that detects leaf diseases from a smartphone photo and suggests safe treatments in local languages.",
             "Agriculture", "Warangal, Telangana", "", "In Progress", 342, uid_public, utc_iso(96)),
            ("Rural Primary Health Clinics Lack Fast Triage & Prescription Clarity",
             "At rural Primary Health Centres, one doctor handles 120+ patients in 4 hours. Elderly patients frequently confuse morning/night tablet dosages due to handwritten prescriptions. How can AI pre-screening and voice prescription readers help?",
             "Healthcare", "Satara, Maharashtra", "", "Open", 289, uid_innovator, utc_iso(72)),
            ("Unpredictable College & City Bus Arrival Times Causing 45-Min Daily Delays",
             "Students and daily commuters wait blindly at stops because municipal and campus buses lack live ETA predictions and crowd indicators.",
             "Transportation", "Hyderabad, India", "", "In Progress", 265, uid_student, utc_iso(56)),
            ("Personalized Concept-Gap Detection for First-Generation Engineering Students",
             "Many first-year BTech students struggle in Data Structures and ML Math because foundational gaps go undetected until mid-semester exams. We need an adaptive AI diagnostic companion.",
             "Education", "Bengaluru, Karnataka", "", "Solved", 410, uid_student, utc_iso(48)),
            ("Overflowing Apartment Dry/Wet Waste Bins Due to Poor Segregation",
             "Residents are confused about multi-layer plastics, soiled paper, and e-waste. Can computer vision or smart bin feedback make household waste segregation effortless?",
             "Environment", "Pune, Maharashtra", "", "Open", 198, uid_innovator, utc_iso(32)),
            ("Detecting Fake UPI Payment Screenshots & Phishing Links for Elderly Users",
             "Senior citizens and small shopkeepers are increasingly targeted by spoofed payment confirmation screens and lookalike SMS links. Need a zero-friction Android verification tool.",
             "Technology", "Chennai, Tamil Nadu", "", "Open", 318, uid_owner, utc_iso(20)),
            ("Rooftop Water Tank Overflow & Hidden Pipeline Leakage in Homes",
             "Thousands of liters of drinking water overflow every morning across apartment rooftops when motor pumps are left on, while subsurface leaks go unnoticed.",
             "Household Problems", "Jaipur, Rajasthan", "", "Open", 144, uid_public, utc_iso(12)),
            ("Real-Time Sign Language to Voice Bridge at Public Help Desks",
             "Deaf and hard-of-hearing citizens face major communication barriers at railway counters, banks, and hospitals. A webcam-based ISL translator could make desks inclusive.",
             "Social Issues", "New Delhi, India", "", "In Progress", 227, uid_student, utc_iso(6)),
            ("Unified Campus Lost-and-Found & Micro-Equipment Sharing Hub",
             "Students buy Arduino kits, multimeters, or textbooks for one semester and leave them unused while juniors repurchase the same gear.",
             "Others", "Kochi, Kerala", "", "Open", 95, uid_student, utc_iso(3)),
        ]
        conn.executemany(
            """INSERT INTO problems (title, description, category, location, image_urls, status, views, user_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            problems,
        )

        solutions = [
            ("LeafScan Lite: TFLite MobileNetV3 Offline Crop Disease Detector",
             "1. Train a quantized MobileNetV3-Small model on PlantVillage + local field photos (4.2 MB TFLite).\n2. Run inference completely offline on low-end Android phones in under 180ms.\n3. Display ICAR-verified organic & chemical dosage cards with local audio.",
             "", 1, 1, uid_student, utc_iso(80)),
            ("WhatsApp + IVR Photo Diagnosis Fallback for Feature Phones",
             "Allow village kiosks to forward leaf photos to a Python webhook that returns an automated regional voice diagnosis within 5 seconds.",
             "", 0, 1, uid_innovator, utc_iso(68)),
            ("Crowd-Sourced Shuttle Ping + Delay Forecaster",
             "Combine passenger GPS check-ins with historical junction congestion features to broadcast +/- 2 min ETAs on a mobile PWA.",
             "", 0, 3, uid_owner, utc_iso(40)),
            ("Prerequisite Knowledge Graph + 10-Minute Diagnostic Quiz",
             "Map engineering modules to prerequisite math/coding concepts and pinpoint exact weak nodes with curated 5-minute micro-lessons.",
             "", 1, 4, uid_innovator, utc_iso(36)),
            ("MediaPipe Hand Landmark + Sequence Real-Time ISL Interpreter",
             "Extract hand keypoints via webcam at 30 FPS and synthesize clear speech output at public service counters.",
             "", 0, 8, uid_owner, utc_iso(4)),
        ]
        conn.executemany(
            """INSERT INTO solutions (title, description, image_urls, is_accepted, problem_id, user_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            solutions,
        )

        likes = [
            (1, uid_owner, utc_iso(70)), (1, uid_student, utc_iso(69)), (1, uid_innovator, utc_iso(68)),
            (2, uid_owner, utc_iso(50)), (2, uid_student, utc_iso(49)),
            (3, uid_owner, utc_iso(35)), (3, uid_innovator, utc_iso(34)), (3, uid_public, utc_iso(33)),
            (4, uid_owner, utc_iso(30)), (4, uid_public, utc_iso(29)),
            (6, uid_student, utc_iso(15)), (6, uid_innovator, utc_iso(14)), (6, uid_public, utc_iso(13)),
            (8, uid_innovator, utc_iso(5)), (8, uid_public, utc_iso(4)),
        ]
        conn.executemany("INSERT INTO problem_likes (problem_id, user_id, created_at) VALUES (?, ?, ?)", likes)

        upvotes = [
            (1, uid_public, utc_iso(60)), (1, uid_owner, utc_iso(59)), (1, uid_innovator, utc_iso(58)),
            (3, uid_student, utc_iso(30)), (4, uid_student, utc_iso(28)), (4, uid_owner, utc_iso(27)),
        ]
        conn.executemany("INSERT INTO solution_upvotes (solution_id, user_id, created_at) VALUES (?, ?, ?)", upvotes)

        comments = [
            ("We tested a 4MB TFLite model in our college lab—runs smoothly even on 2GB RAM Android phones!", 1, uid_student, utc_iso(75)),
            ("Adding Telugu & Hindi voice output will make this immediately usable in our mandal.", 1, uid_public, utc_iso(70)),
            ("Great BTech CSE AIML topic! Happy to mentor any student turning this into a working prototype.", 6, uid_owner, utc_iso(14)),
        ]
        conn.executemany("INSERT INTO comments (content, problem_id, user_id, created_at) VALUES (?, ?, ?, ?)", comments)

        notifs = [
            (uid_owner, "solution", "New Solution Submitted", "Aarav Sharma submitted 'LeafScan Lite' on Tomato Leaf Blight.", "/problems/1", 0, utc_iso(2)),
            (uid_owner, "comment", "New Comment on Tech Security", "Priya Nair replied to your discussion on UPI Phishing Detection.", "/problems/6", 0, utc_iso(5)),
            (uid_owner, "like", "Your Problem is Trending!", "3 community members liked 'Detecting Fake UPI Payment Screenshots'.", "/problems/6", 0, utc_iso(9)),
            (uid_owner, "update", "Problem Status Updated", "'Real-Time Sign Language to Voice Bridge' moved to In Progress.", "/problems/8", 1, utc_iso(18)),
            (uid_owner, "achievement", "Achievement Unlocked: AIML Changemaker!", "You earned 420 Impact Points on Problem2Solution.", "/profile", 1, utc_iso(24)),
            (uid_student, "achievement", "Achievement Unlocked: Verified Innovator!", "Your LeafScan Lite solution was marked as Accepted (+100 pts).", "/problems/1", 0, utc_iso(10)),
        ]
        conn.executemany(
            "INSERT INTO notifications (user_id, notif_type, title, message, link_url, is_read, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            notifs,
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Pure-Python AI/ML SolutionBot (TF-IDF Cosine Similarity + Intent Engine)
# ---------------------------------------------------------------------------
CATEGORY_KEYWORDS = {
    "Agriculture": ["farm", "farmer", "crop", "soil", "irrigation", "pest", "harvest", "agriculture", "plant", "leaf", "disease", "yield"],
    "Education": ["student", "school", "college", "university", "study", "exam", "teacher", "learning", "course", "campus", "notes"],
    "Healthcare": ["health", "hospital", "doctor", "patient", "clinic", "medicine", "medical", "ambulance", "mental", "blood", "diagnostic"],
    "Technology": ["ai", "ml", "machine learning", "software", "app", "website", "cyber", "security", "python", "cloud", "iot", "upi", "phishing"],
    "Environment": ["waste", "plastic", "recycle", "pollution", "air", "water", "climate", "solar", "energy", "green", "environment"],
    "Transportation": ["traffic", "bus", "train", "road", "accident", "parking", "commute", "ev", "charging", "transport", "route"],
    "Household Problems": ["home", "house", "kitchen", "water tank", "electricity", "bill", "leak", "appliance", "repair", "plumbing"],
    "Social Issues": ["safety", "women", "elderly", "accessibility", "blind", "deaf", "sign language", "civic", "rural", "fraud", "scam"],
    "Others": ["idea", "general", "startup", "business", "event", "other"],
}

DOMAIN_SOLUTIONS = {
    "Agriculture": (
        [
            "Deploy an offline MobileNetV3 / TFLite vision model that scans crop leaves from an Android camera to catch early blight.",
            "Combine low-cost ESP32 soil moisture sensors with local rainfall forecasts to automate drip irrigation.",
            "Offer voice-guided treatment & mandi price advisories in regional languages.",
        ],
        "Smart Crop Doctor & Irrigation Advisor (MobileNet leaf disease classifier + IoT moisture dashboard).",
    ),
    "Education": (
        [
            "Build an adaptive AI diagnostic quiz that pinpoints prerequisite math or coding gaps in 10 minutes.",
            "Generate concise audio & flashcard summaries from lecture notes for low-bandwidth students.",
            "Create peer-verified doubt resolution rooms with Impact Points.",
        ],
        "EduPulse AI: Personalized Concept-Gap Tutor & Automated Study Companion.",
    ),
    "Healthcare": (
        [
            "Implement an AI symptom-triage assistant that prioritizes urgent rural clinic cases over low bandwidth.",
            "Build a camera prescription reader that speaks dosage timings clearly in local languages.",
            "Add SMS/wearable vitals anomaly alerts for early chronic care follow-ups.",
        ],
        "MedBridge Triage: Multimodal Symptom Screener & Voice Prescription Assistant.",
    ),
    "Technology": (
        [
            "Use lightweight anomaly detection models to flag spoofed UPI screenshots and phishing SMS URLs.",
            "Build an offline-first Progressive Web App backed by a clean Python API.",
            "Automate manual verification workflows with rule + ML scoring pipelines.",
        ],
        "ShieldNet AI: Real-Time UPI & Phishing Verifier built in Python.",
    ),
    "Environment": (
        [
            "Build a camera-assisted smart bin classifier separating dry, wet, e-waste, and recyclable plastics.",
            "Create a neighborhood AQI & water-quality map powered by community photo reports.",
            "Reward verified household recycling pickups with green community points.",
        ],
        "EcoSort Vision: Automated Waste Segregation & Smart Collection Optimizer.",
    ),
    "Transportation": (
        [
            "Detect road potholes from dashcam frames and send GPS-tagged alerts to civic teams.",
            "Forecast peak bus/shuttle delays using crowd-sourced rider check-ins.",
            "Provide live EV charging slot availability and wait-time estimates.",
        ],
        "RoadSense AI: Dashcam Pothole Detector & Live Transit ETA Predictor.",
    ),
    "Household Problems": (
        [
            "Use a low-cost ultrasonic sensor on rooftop tanks to trigger mobile alerts before overflow.",
            "Track appliance standby loads to cut monthly electricity bills by 15-25%.",
            "Provide step-by-step illustrated DIY repair & leak checklists.",
        ],
        "AquaGuard Home: Ultrasonic Water Tank Overflow Preventer & Leak Alert System.",
    ),
    "Social Issues": (
        [
            "Build a one-tap SOS & well-lit safe-route navigator verified by local commuters.",
            "Translate Indian Sign Language gestures to speech via webcam landmarks for public desks.",
            "Send plain-language fraud alerts tailored for senior citizens.",
        ],
        "SignVoice & SafePath: Real-Time Sign-Language Bridge and Community Safety Router.",
    ),
    "Others": (
        [
            "Define who faces the pain point, what triggers it, and the smallest testable fix.",
            "Prototype a minimal Python web flow and validate with 5 real users.",
            "Post the challenge on Problem2Solution to attract multi-disciplinary collaborators.",
        ],
        "CivicSpark Hub: Micro-Challenge Matcher connecting local needs with student builders.",
    ),
}

STOPWORDS = {"the", "a", "an", "is", "are", "to", "for", "of", "in", "on", "and", "or", "with", "my", "our", "how", "can", "i", "we", "it", "this", "that"}


def _tokenize(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS and len(w) > 1]


def recommend_category(text: str) -> tuple[str, list[tuple[str, int]]]:
    lowered = text.lower()
    scores = {}
    for cat, kws in CATEGORY_KEYWORDS.items():
        score = 0
        for kw in kws:
            if re.search(rf"\b{re.escape(kw)}\b", lowered):
                score += 2
            elif kw in lowered:
                score += 1
        scores[cat] = score
    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    best = ranked[0][0]
    if ranked[0][1] == 0:
        best = "Technology" if any(w in lowered for w in ["app", "bot", "ai", "web", "code"]) else "Others"
    return best, ranked[:3]


def find_similar_problems_tfidf(query: str, conn: sqlite3.Connection, top_k: int = 3) -> list[dict]:
    """Pure-Python TF-IDF + Cosine Similarity search (zero external ML libraries needed)."""
    rows = conn.execute(
        """SELECT p.id, p.title, p.category, p.description,
                  (SELECT COUNT(*) FROM solutions s WHERE s.problem_id = p.id) AS sol_count
           FROM problems p"""
    ).fetchall()
    q_tokens = _tokenize(query)
    if not rows or not q_tokens:
        return []

    docs_tokens = [_tokenize(f"{r['title']} {r['category']} {r['description']}") for r in rows] + [q_tokens]
    n_docs = len(docs_tokens)
    df = Counter()
    for toks in docs_tokens:
        for t in set(toks):
            df[t] += 1

    def tfidf_vec(toks: list[str]) -> dict[str, float]:
        tf = Counter(toks)
        total = max(1, len(toks))
        return {
            t: (cnt / total) * (math.log((1 + n_docs) / (1 + df[t])) + 1.0)
            for t, cnt in tf.items()
        }

    q_vec = tfidf_vec(q_tokens)
    q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

    scored = []
    for idx, row in enumerate(rows):
        d_vec = tfidf_vec(docs_tokens[idx])
        d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
        dot = sum(q_vec[t] * d_vec[t] for t in q_vec if t in d_vec)
        sim = dot / (q_norm * d_norm)
        if sim > 0.05:
            scored.append((sim, row))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [
        {
            "id": r["id"],
            "title": r["title"],
            "category": r["category"],
            "solutions_count": r["sol_count"],
            "score": round(sim * 100),
        }
        for sim, r in scored[:top_k]
    ]


def generate_bot_reply(message: str, conn: sqlite3.Connection) -> dict:
    msg = (message or "").strip()
    if not msg:
        return {"reply": WELCOME_BOT_MSG, "similar_problems": [], "quick_actions": []}

    lower = msg.lower()
    best_cat, top_cats = recommend_category(msg)
    similar = find_similar_problems_tfidf(msg, conn)

    if any(p in lower for p in ["how does problem2solution", "about problem2solution", "what is problem2solution", "how to use", "guest", "points"]):
        return {
            "reply": (
                "**About Problem2Solution — Every Problem Deserves a Solution!**\n\n"
                "Problem2Solution connects people facing real-world challenges with **Students, Innovators, Developers, Farmers, and Public Users**.\n\n"
                "• **Browse & Search:** Explore trending problems across 9 categories.\n"
                "• **Post a Problem:** Share challenges with photos, categories, and optional location (+25 pts).\n"
                "• **Submit Solutions:** Propose fixes or AI architectures (+40 pts) and earn Verified Innovator badges.\n"
                "• **Guest Friendly:** Visitors can browse solutions and chat with **SolutionBot** anytime without registering."
            ),
            "similar_problems": similar,
            "quick_actions": [
                {"label": "Explore Categories", "url": "/categories"},
                {"label": "Post a Problem", "url": "/post-problem"},
            ],
        }

    if any(p in lower for p in ["problem statement", "write a statement", "help me write", "draft problem", "format my problem"]):
        cleaned = re.sub(
            r"^(help me (write|draft|create) (a )?(problem statement|statement)( for| about)?|write problem statement[: ]*)",
            "", msg, flags=re.IGNORECASE
        ).strip(" .:-")
        topic = cleaned if len(cleaned) >= 6 else "inefficiencies in everyday community workflows"
        title = f"Smart {best_cat} Solution for {topic[:70].capitalize()}"
        desc = (
            f"1. Background: Users in {best_cat} face recurring challenges around {topic}.\n"
            f"2. Core Gap: Existing manual processes are slow, costly, or inaccessible.\n"
            f"3. Target Impact: Solving this empowers students, citizens, and local communities.\n"
            f"4. Proposed Direction: A mobile + web AI-assisted workflow."
        )
        prefill = (
            f"/post-problem?title={urllib.parse.quote_plus(title)}"
            f"&category={urllib.parse.quote_plus(best_cat)}"
            f"&description={urllib.parse.quote_plus(desc)}"
        )
        return {
            "reply": f"Here is a structured **Problem Statement** (Recommended Category: **{best_cat}**):\n\n**Title:** {title}\n\n{desc}",
            "similar_problems": similar,
            "quick_actions": [{"label": "Use This in Post a Problem", "url": prefill}],
        }

    if any(p in lower for p in ["project idea", "btech", "student project", "aiml project", "final year", "hackathon"]):
        ideas = [
            f"1. **Agriculture:** {DOMAIN_SOLUTIONS['Agriculture'][1]}",
            f"2. **Healthcare:** {DOMAIN_SOLUTIONS['Healthcare'][1]}",
            f"3. **Environment:** {DOMAIN_SOLUTIONS['Environment'][1]}",
            f"4. **Transportation:** {DOMAIN_SOLUTIONS['Transportation'][1]}",
        ]
        if best_cat not in {"Agriculture", "Healthcare", "Environment", "Transportation"}:
            ideas.insert(0, f"★ **Top Match ({best_cat}):** {DOMAIN_SOLUTIONS[best_cat][1]}")
        return {
            "reply": (
                "Here are high-impact **BTech CSE (AIML) Project Ideas** grounded in real problems:\n\n"
                + "\n".join(ideas)
                + "\n\n**Stack:** Python + SQLite + TF-IDF/Vision Models + Mobile-Responsive UI."
            ),
            "similar_problems": similar,
            "quick_actions": [
                {"label": f"Browse {best_cat} Problems", "url": f"/categories?selected={urllib.parse.quote_plus(best_cat)}"},
                {"label": "Post a Project Problem", "url": "/post-problem"},
            ],
        }

    if any(p in lower for p in ["recommend a category", "which category", "what category", "categorize"]):
        cat_str = ", ".join(f"**{name}**" for name, _ in top_cats)
        return {
            "reply": f"Best matching category: **{best_cat}**.\nTop candidates: {cat_str}.\nTell me more details and I can draft your problem statement too!",
            "similar_problems": similar,
            "quick_actions": [
                {"label": f"View {best_cat}", "url": f"/categories?selected={urllib.parse.quote_plus(best_cat)}"},
                {"label": "Post Under Category", "url": f"/post-problem?category={urllib.parse.quote_plus(best_cat)}"},
            ],
        }

    if any(p in lower for p in ["mvp", "innovator", "guide me", "how to build", "prototype"]):
        sols, _ = DOMAIN_SOLUTIONS.get(best_cat, DOMAIN_SOLUTIONS["Others"])
        return {
            "reply": (
                f"**Innovator MVP Blueprint ({best_cat}):**\n\n"
                f"1. Validate user pain points from community comments & likes.\n"
                f"2. Start with one core feature: {sols[0]}\n"
                f"3. Publish your prototype steps on Problem2Solution to earn **+40 Impact Points**!"
            ),
            "similar_problems": similar,
            "quick_actions": [{"label": "Browse Open Problems", "url": "/home"}],
        }

    if lower in {"hi", "hello", "hey", "hii", "namaste"}:
        return {
            "reply": "Hello! 👋 I'm **SolutionBot**. Tell me any real-life problem and I'll recommend a category, suggest solutions, and find similar community challenges!",
            "similar_problems": [],
            "quick_actions": [],
        }

    sols, proj = DOMAIN_SOLUTIONS.get(best_cat, DOMAIN_SOLUTIONS["Others"])
    bullets = "\n".join(f"• {s}" for s in sols)
    prefill = (
        f"/post-problem?title={urllib.parse.quote_plus(f'Smart {best_cat} Challenge')}"
        f"&category={urllib.parse.quote_plus(best_cat)}"
        f"&description={urllib.parse.quote_plus(msg)}"
    )
    return {
        "reply": (
            f"I matched your problem to **{best_cat}**.\n\n"
            f"**Possible Solutions:**\n{bullets}\n\n"
            f"**Student / Innovator Project Idea:** {proj}"
        ),
        "similar_problems": similar,
        "quick_actions": [
            {"label": f"Post in {best_cat}", "url": prefill},
            {"label": f"Browse {best_cat}", "url": f"/categories?selected={urllib.parse.quote_plus(best_cat)}"},
        ],
    }


# ---------------------------------------------------------------------------
# Pure-Python Multipart Form Parser (Works on Python 3.10–3.13+, zero cgi)
# ---------------------------------------------------------------------------
def parse_multipart(body: bytes, content_type: str) -> tuple[dict[str, list[str]], dict[str, list[tuple[str, bytes]]]]:
    fields: dict[str, list[str]] = {}
    files: dict[str, list[tuple[str, bytes]]] = {}
    match = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type)
    if not match:
        return fields, files
    boundary = (match.group(1) or match.group(2)).encode("latin-1")
    delimiter = b"--" + boundary
    for part in body.split(delimiter):
        part = part.strip(b"\r\n")
        if not part or part == b"--":
            continue
        if b"\r\n\r\n" in part:
            raw_headers, content = part.split(b"\r\n\r\n", 1)
        elif b"\n\n" in part:
            raw_headers, content = part.split(b"\n\n", 1)
        else:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        header_text = raw_headers.decode("utf-8", errors="replace")
        name_m = re.search(r'name="([^"]+)"', header_text)
        if not name_m:
            continue
        field_name = name_m.group(1)
        file_m = re.search(r'filename="([^"]*)"', header_text)
        if file_m is not None:
            filename = Path(file_m.group(1)).name
            if filename:
                files.setdefault(field_name, []).append((filename, content))
        else:
            fields.setdefault(field_name, []).append(content.decode("utf-8", errors="replace"))
    return fields, files


def save_uploaded_files(file_list: list[tuple[str, bytes]]) -> list[str]:
    urls = []
    for filename, data in file_list:
        ext = Path(filename).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS or not data or len(data) > MAX_UPLOAD_BYTES:
            continue
        out_name = f"{secrets.token_hex(10)}{ext}"
        (UPLOAD_DIR / out_name).write_bytes(data)
        urls.append(f"/uploads/{out_name}")
    return urls


# ---------------------------------------------------------------------------
# Embedded CSS, JS & HTML Shell (Purple #7138B8 / #A879D8 / #FFFFFF / #F3EAFE)
# ---------------------------------------------------------------------------
APP_CSS = """
:root {
  --primary: #7138B8; --primary-dark: #582699; --secondary: #A879D8;
  --bg: #FFFFFF; --soft-bg: #F3EAFE; --soft-bg-2: #FAF7FF; --border: #E8D9FA;
  --text: #1F1235; --text-muted: #5F5178; --success: #15803D; --success-bg: #DCFCE7;
  --warning: #B45309; --warning-bg: #FEF3C7; --danger: #B91C1C; --danger-bg: #FEE2E2;
  --shadow-sm: 0 4px 14px rgba(113,56,184,0.08); --shadow-md: 0 12px 30px rgba(113,56,184,0.12);
  --shadow-lg: 0 20px 44px rgba(113,56,184,0.18);
}
* { box-sizing: border-box; }
html, body { margin:0; padding:0; font-family: "Plus Jakarta Sans", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#fff; color:var(--text); line-height:1.55; }
a { color:inherit; text-decoration:none; }
img { max-width:100%; display:block; }
.container { width:100%; max-width:1160px; margin:0 auto; padding:0 18px; }
.main-content { padding-top:24px; padding-bottom:108px; min-height:calc(100vh - 140px); }
@media (min-width:960px) { .main-content { padding-top:32px; padding-bottom:92px; } }

.top-header { position:sticky; top:0; z-index:90; background:rgba(255,255,255,0.95); backdrop-filter:blur(10px); border-bottom:1px solid var(--border); }
.header-inner { display:flex; align-items:center; justify-content:space-between; height:68px; gap:12px; }
.brand-logo { display:inline-flex; align-items:center; gap:10px; font-weight:800; font-size:1.15rem; letter-spacing:-0.02em; }
.brand-logo .accent { color:var(--primary); }
.desktop-nav { display:none; align-items:center; gap:6px; }
@media (min-width:960px) { .desktop-nav { display:flex; } }
.nav-link { display:inline-flex; align-items:center; gap:6px; padding:9px 14px; border-radius:999px; font-size:0.92rem; font-weight:600; color:var(--text-muted); white-space:nowrap; }
.nav-link:hover, .nav-link.active { background:var(--soft-bg); color:var(--primary); }
.nav-link.nav-cta { background:var(--primary); color:#fff; box-shadow:var(--shadow-sm); }
.nav-link.nav-cta:hover { background:var(--primary-dark); color:#fff; }
.header-actions { display:flex; align-items:center; gap:10px; }
.icon-btn { position:relative; display:inline-flex; align-items:center; justify-content:center; width:40px; height:40px; border-radius:50%; background:var(--soft-bg-2); border:1px solid var(--border); color:var(--primary); }
.notif-badge { position:absolute; top:-3px; right:-3px; min-width:19px; height:19px; padding:0 5px; border-radius:999px; background:var(--primary); color:#fff; font-size:0.7rem; font-weight:700; display:flex; align-items:center; justify-content:center; border:2px solid #fff; }

.mobile-bottom-nav { position:fixed; bottom:0; left:0; right:0; z-index:95; height:70px; background:#fff; border-top:1px solid var(--border); box-shadow:0 -6px 24px rgba(113,56,184,0.1); display:grid; grid-template-columns:repeat(5,1fr); align-items:center; padding:0 6px; }
@media (min-width:960px) { .mobile-bottom-nav { display:none; } }
.mobile-nav-item { display:flex; flex-direction:column; align-items:center; justify-content:center; gap:2px; font-size:0.7rem; font-weight:600; color:var(--text-muted); padding:6px 2px; }
.mobile-nav-item.active { color:var(--primary); }
.mobile-nav-plus { display:flex; flex-direction:column; align-items:center; margin-top:-22px; }
.mobile-plus-circle { width:50px; height:50px; border-radius:50%; background:linear-gradient(135deg, var(--primary), var(--secondary)); color:#fff; display:flex; align-items:center; justify-content:center; border:4px solid #fff; box-shadow:0 8px 20px rgba(113,56,184,0.35); font-size:1.5rem; font-weight:700; }
.mobile-nav-plus span { font-size:0.68rem; font-weight:700; color:var(--primary); margin-top:2px; }

.btn { display:inline-flex; align-items:center; justify-content:center; gap:8px; padding:11px 20px; border-radius:999px; font-size:0.93rem; font-weight:700; border:none; cursor:pointer; font-family:inherit; transition:all 0.2s ease; }
.btn-primary { background:linear-gradient(135deg, var(--primary), #874AD0); color:#fff; box-shadow:var(--shadow-sm); }
.btn-primary:hover { background:linear-gradient(135deg, var(--primary-dark), var(--primary)); transform:translateY(-1px); }
.btn-secondary { background:var(--soft-bg); color:var(--primary); border:1px solid var(--border); }
.btn-outline { background:#fff; color:var(--primary); border:1.5px solid var(--primary); }
.btn-ghost { background:transparent; color:var(--text-muted); }
.btn-danger { background:var(--danger-bg); color:var(--danger); }
.btn-sm { padding:7px 14px; font-size:0.84rem; }

.card { background:#fff; border:1px solid var(--border); border-radius:18px; padding:20px; box-shadow:var(--shadow-sm); }
.card-hover:hover { transform:translateY(-2px); box-shadow:var(--shadow-md); }
.soft-panel { background:var(--soft-bg); border:1px solid var(--border); border-radius:22px; padding:22px; }

.badge { display:inline-flex; align-items:center; gap:4px; padding:4px 11px; border-radius:999px; font-size:0.76rem; font-weight:700; }
.badge-purple { background:var(--soft-bg); color:var(--primary); }
.badge-secondary { background:#F4ECFE; color:#6B32B0; }
.badge-open { background:#EDE9FE; color:#5B21B6; }
.badge-progress { background:var(--warning-bg); color:var(--warning); }
.badge-solved { background:var(--success-bg); color:var(--success); }
.badge-owner { background:linear-gradient(135deg, var(--primary), var(--secondary)); color:#fff; }

.hero-grid { display:grid; grid-template-columns:1fr; gap:26px; align-items:center; padding:18px 0 30px; }
@media (min-width:900px) { .hero-grid { grid-template-columns:1.1fr 0.9fr; padding:34px 0 40px; } }
.hero-title { font-size:clamp(2rem, 4.2vw, 3.15rem); line-height:1.12; letter-spacing:-0.03em; margin:0 0 14px; }
.gradient-text { background:linear-gradient(135deg, var(--primary), var(--secondary)); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }
.stats-strip { display:grid; grid-template-columns:repeat(2,1fr); gap:12px; margin-top:24px; }
@media (min-width:640px) { .stats-strip { grid-template-columns:repeat(4,1fr); } }
.stat-box { background:var(--soft-bg-2); border:1px solid var(--border); border-radius:12px; padding:14px; }
.stat-box strong { display:block; font-size:1.35rem; color:var(--primary); }
.stat-box span { font-size:0.8rem; color:var(--text-muted); font-weight:600; }

.grid-2 { display:grid; grid-template-columns:1fr; gap:18px; }
.grid-3 { display:grid; grid-template-columns:1fr; gap:18px; }
@media (min-width:680px) { .grid-2, .grid-3 { grid-template-columns:repeat(2,1fr); } }
@media (min-width:980px) { .grid-3 { grid-template-columns:repeat(3,1fr); } }

.dashboard-banner { background:linear-gradient(135deg, var(--primary) 0%, #8B52D0 55%, var(--secondary) 100%); color:#fff; border-radius:24px; padding:26px 24px; box-shadow:var(--shadow-md); margin-bottom:24px; }
.search-bar-form { display:flex; flex-wrap:wrap; gap:10px; margin-top:16px; }
.search-input-wrap { flex:1 1 250px; position:relative; }
.search-input-wrap input { width:100%; height:45px; border-radius:999px; border:none; padding:0 18px 0 40px; font-size:0.94rem; outline:none; }
.search-input-icon { position:absolute; left:14px; top:50%; transform:translateY(-50%); }

.section-header { display:flex; align-items:center; justify-content:space-between; gap:12px; margin:24px 0 14px; }
.section-title { font-size:1.22rem; font-weight:800; margin:0; }
.category-scroll { display:flex; gap:10px; overflow-x:auto; padding-bottom:6px; }
.category-pill { flex:0 0 auto; padding:9px 15px; border-radius:999px; background:var(--soft-bg-2); border:1px solid var(--border); font-weight:600; font-size:0.86rem; }
.category-pill.active, .category-pill:hover { background:var(--primary); color:#fff; border-color:var(--primary); }

.problem-card { display:flex; flex-direction:column; justify-content:space-between; gap:12px; }
.problem-title { font-size:1.05rem; font-weight:700; margin:0; line-height:1.35; }
.problem-excerpt { font-size:0.9rem; color:var(--text-muted); margin:0; display:-webkit-box; -webkit-line-clamp:3; -webkit-box-orient:vertical; overflow:hidden; }
.problem-footer { display:flex; align-items:center; justify-content:space-between; gap:10px; padding-top:10px; border-top:1px solid var(--soft-bg); font-size:0.83rem; color:var(--text-muted); }
.avatar-circle { width:34px; height:34px; border-radius:50%; background:linear-gradient(135deg, var(--primary), var(--secondary)); color:#fff; font-weight:800; font-size:0.86rem; display:inline-flex; align-items:center; justify-content:center; overflow:hidden; flex-shrink:0; }
.avatar-circle img { width:100%; height:100%; object-fit:cover; }

.form-group { margin-bottom:15px; }
.form-label { display:block; font-weight:700; font-size:0.88rem; margin-bottom:6px; }
.form-control { width:100%; padding:11px 14px; border-radius:12px; border:1.5px solid var(--border); background:#fff; color:var(--text); font-size:0.94rem; font-family:inherit; }
.form-control:focus { outline:none; border-color:var(--primary); box-shadow:0 0 0 3px rgba(113,56,184,0.14); }
.role-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; }
.role-option input { display:none; }
.role-card { display:flex; flex-direction:column; align-items:center; text-align:center; gap:4px; padding:12px 8px; border-radius:12px; border:1.5px solid var(--border); background:var(--soft-bg-2); cursor:pointer; font-weight:700; font-size:0.83rem; }
.role-option input:checked + .role-card { background:var(--soft-bg); border-color:var(--primary); color:var(--primary); }

.alert { padding:12px 16px; border-radius:12px; margin-bottom:16px; font-size:0.92rem; font-weight:600; }
.alert-error { background:var(--danger-bg); color:var(--danger); }
.alert-success { background:var(--success-bg); color:var(--success); }
.alert-info { background:var(--soft-bg); color:var(--primary); }

.tabs-row { display:flex; flex-wrap:wrap; gap:8px; border-bottom:1px solid var(--border); padding-bottom:12px; margin-bottom:20px; }
.tab-btn { padding:8px 15px; border-radius:999px; font-weight:700; font-size:0.87rem; color:var(--text-muted); background:var(--soft-bg-2); }
.tab-btn.active { background:var(--primary); color:#fff; }

.bot-shell { display:grid; grid-template-columns:1fr; gap:20px; }
@media (min-width:900px) { .bot-shell { grid-template-columns:305px 1fr; } }
.chat-window { background:#fff; border:1px solid var(--border); border-radius:22px; box-shadow:var(--shadow-md); display:flex; flex-direction:column; height:560px; overflow:hidden; }
.chat-header { background:linear-gradient(135deg, var(--primary), var(--secondary)); color:#fff; padding:15px 20px; display:flex; align-items:center; justify-content:space-between; }
.chat-messages { flex:1; overflow-y:auto; padding:16px; background:var(--soft-bg-2); display:flex; flex-direction:column; gap:12px; }
.chat-bubble { max-width:85%; padding:12px 15px; border-radius:18px; font-size:0.92rem; white-space:pre-line; box-shadow:0 2px 8px rgba(113,56,184,0.06); }
.chat-bubble.bot { align-self:flex-start; background:#fff; border:1px solid var(--border); border-bottom-left-radius:4px; }
.chat-bubble.user { align-self:flex-end; background:var(--primary); color:#fff; border-bottom-right-radius:4px; }
.chat-input-bar { display:flex; gap:10px; padding:12px 14px; background:#fff; border-top:1px solid var(--border); }
.chat-input-bar input { flex:1; border:1.5px solid var(--border); border-radius:999px; padding:10px 16px; outline:none; font-family:inherit; }
.chip-btn { display:inline-flex; align-items:center; gap:6px; padding:8px 13px; border-radius:999px; background:var(--soft-bg); color:var(--primary); border:1px solid var(--border); font-size:0.81rem; font-weight:600; cursor:pointer; text-align:left; font-family:inherit; }
.chip-btn:hover { background:var(--primary); color:#fff; }

.bot-fab { position:fixed; right:16px; bottom:84px; z-index:92; display:inline-flex; align-items:center; gap:8px; padding:11px 16px; border-radius:999px; background:linear-gradient(135deg, var(--primary), #8E55D1); color:#fff; border:2px solid #fff; box-shadow:var(--shadow-lg); cursor:pointer; font-weight:700; font-size:0.86rem; font-family:inherit; }
@media (min-width:960px) { .bot-fab { bottom:20px; right:20px; } }
.bot-drawer { position:fixed; right:16px; bottom:142px; z-index:98; width:min(390px, calc(100vw - 32px)); height:480px; background:#fff; border:1px solid var(--border); border-radius:22px; box-shadow:var(--shadow-lg); display:none; flex-direction:column; overflow:hidden; }
.bot-drawer.open { display:flex; }
@media (min-width:960px) { .bot-drawer { bottom:80px; right:20px; } }

.action-pill { display:inline-flex; align-items:center; gap:6px; padding:7px 13px; border-radius:999px; border:1px solid var(--border); background:var(--soft-bg-2); font-weight:600; font-size:0.85rem; cursor:pointer; font-family:inherit; }
.action-pill.active, .action-pill:hover { background:var(--soft-bg); border-color:var(--primary); color:var(--primary); }
.toast { position:fixed; top:80px; right:20px; z-index:120; background:var(--text); color:#fff; padding:11px 16px; border-radius:12px; font-size:0.87rem; font-weight:600; opacity:0; pointer-events:none; transition:opacity 0.25s ease; }
.toast.show { opacity:1; }
.progress-track { width:100%; height:8px; border-radius:999px; background:var(--soft-bg); overflow:hidden; margin-top:8px; }
.progress-fill { height:100%; border-radius:999px; background:linear-gradient(90deg, var(--primary), var(--secondary)); }
.preview-grid { display:flex; flex-wrap:wrap; gap:10px; margin-top:10px; }
.preview-thumb { width:88px; height:88px; border-radius:12px; object-fit:cover; border:1px solid var(--border); }
.site-footer { border-top:1px solid var(--border); background:var(--soft-bg-2); padding:22px 0; font-size:0.85rem; color:var(--text-muted); margin-bottom:70px; }
@media (min-width:960px) { .site-footer { margin-bottom:0; padding-bottom:68px; } }
"""

APP_JS = """
function showToast(msg) {
  const t = document.getElementById("p2s-toast");
  if (!t) return;
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 2500);
}
async function toggleLike(pid, btn) {
  const res = await fetch(`/problems/${pid}/like`, { method: "POST" });
  const data = await res.json();
  if (res.status === 401) {
    showToast("Please log in to like problems.");
    setTimeout(() => location.href = "/auth?tab=login", 800);
    return;
  }
  btn.classList.toggle("active", data.liked);
  const c = btn.querySelector(".like-count");
  if (c) c.textContent = data.like_count;
}
async function toggleSolutionUpvote(sid, btn) {
  const res = await fetch(`/solutions/${sid}/upvote`, { method: "POST" });
  const data = await res.json();
  if (res.status === 401) {
    showToast("Please log in to upvote solutions.");
    setTimeout(() => location.href = "/auth?tab=login", 800);
    return;
  }
  btn.classList.toggle("active", data.upvoted);
  const c = btn.querySelector(".upvote-count");
  if (c) c.textContent = data.upvote_count;
}
async function shareProblem(title, path) {
  const url = location.origin + path;
  if (navigator.share) { try { await navigator.share({ title, url }); return; } catch (_) {} }
  try { await navigator.clipboard.writeText(url); showToast("Problem link copied!"); }
  catch (_) { showToast("Share: " + url); }
}
function previewSelectedImages(input, containerId) {
  const box = document.getElementById(containerId);
  if (!box) return;
  box.innerHTML = "";
  Array.from(input.files || []).forEach(f => {
    if (!f.type.startsWith("image/")) return;
    const img = document.createElement("img");
    img.className = "preview-thumb";
    img.src = URL.createObjectURL(f);
    box.appendChild(img);
  });
}
function toggleBotDrawer(force) {
  const d = document.getElementById("bot-drawer");
  if (!d) return;
  d.classList.toggle("open", typeof force === "boolean" ? force : !d.classList.contains("open"));
}
function fmtBot(txt) {
  return txt.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/\\*\\*(.+?)\\*\\*/g,"<strong>$1</strong>");
}
function appendBubble(box, role, txt, extra = {}) {
  const b = document.createElement("div");
  b.className = "chat-bubble " + role;
  b.innerHTML = fmtBot(txt);
  if (extra.similar_problems && extra.similar_problems.length) {
    const d = document.createElement("div");
    d.style.cssText = "margin-top:9px;padding-top:8px;border-top:1px solid #E8D9FA;";
    d.innerHTML = "<div style='font-size:0.78rem;font-weight:700;color:#7138B8;margin-bottom:4px;'>Matching Community Problems:</div>";
    extra.similar_problems.forEach(p => {
      const a = document.createElement("a");
      a.href = "/problems/" + p.id;
      a.style.cssText = "display:block;font-size:0.81rem;color:#582699;font-weight:600;margin-bottom:3px;";
      a.textContent = `→ ${p.title} (${p.category}, ${p.solutions_count} solutions)`;
      d.appendChild(a);
    });
    b.appendChild(d);
  }
  if (extra.quick_actions && extra.quick_actions.length) {
    const d = document.createElement("div");
    d.style.cssText = "display:flex;flex-wrap:wrap;gap:6px;margin-top:9px;";
    extra.quick_actions.forEach(act => {
      const a = document.createElement("a");
      a.href = act.url;
      a.className = "chip-btn";
      a.textContent = act.label;
      d.appendChild(a);
    });
    b.appendChild(d);
  }
  box.appendChild(b);
  box.scrollTop = box.scrollHeight;
}
async function sendBotMessage(msg, boxId, inputEl) {
  const t = (msg || "").trim();
  if (!t) return;
  const box = document.getElementById(boxId);
  if (!box) return;
  appendBubble(box, "user", t);
  if (inputEl) inputEl.value = "";
  const res = await fetch("/api/solutionbot", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: t })
  });
  const data = await res.json();
  appendBubble(box, "bot", data.reply || "Let's explore solutions together!", data);
}
document.addEventListener("DOMContentLoaded", () => {
  const df = document.getElementById("bot-drawer-form");
  const di = document.getElementById("bot-drawer-input");
  if (df && di) df.addEventListener("submit", e => { e.preventDefault(); sendBotMessage(di.value, "bot-drawer-messages", di); });
  const pf = document.getElementById("bot-page-form");
  const pi = document.getElementById("bot-page-input");
  if (pf && pi) {
    pf.addEventListener("submit", e => { e.preventDefault(); sendBotMessage(pi.value, "bot-page-messages", pi); });
    if (pf.dataset.initialQuery) sendBotMessage(pf.dataset.initialQuery, "bot-page-messages", null);
  }
});
"""


def esc(val: object) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def status_badge(status: str) -> str:
    cls = "badge-solved" if status == "Solved" else ("badge-progress" if status == "In Progress" else "badge-open")
    return f'<span class="badge {cls}">{esc(status)}</span>'


def render_page(title: str, body_html: str, user: sqlite3.Row | None, unread_count: int, active_nav: str = "home") -> str:
    if user:
        first = esc(str(user["name"]).split(" ")[0])
        initial = esc(str(user["name"])[0].upper())
        user_btn = f'<a href="/profile" class="btn btn-secondary btn-sm" style="padding:6px 12px;"><span class="avatar-circle" style="width:24px;height:24px;font-size:0.72rem;">{initial}</span><span>{first}</span></a>'
    else:
        user_btn = '<a href="/auth?tab=login" class="btn btn-primary btn-sm">Login</a>'

    badge_html = f'<span class="notif-badge">{unread_count}</span>' if unread_count > 0 else ""

    drawer_html = ""
    if active_nav != "solutionbot":
        sugg_btns = "".join(
            f'<button type="button" class="chip-btn" onclick="sendBotMessage(\'{esc(q)}\', \'bot-drawer-messages\', null)">{esc(q)}</button>'
            for q in SUGGESTED_QUESTIONS[:3]
        )
        drawer_html = f"""
        <button type="button" class="bot-fab" onclick="toggleBotDrawer()" aria-label="Open SolutionBot AI">🤖 <span>SolutionBot AI</span></button>
        <aside id="bot-drawer" class="bot-drawer" aria-label="SolutionBot Quick Chat">
          <div class="chat-header">
            <div style="display:flex;align-items:center;gap:10px;">
              <div style="width:34px;height:34px;border-radius:50%;background:rgba(255,255,255,0.2);display:flex;align-items:center;justify-content:center;">🤖</div>
              <div><div style="font-weight:800;font-size:0.95rem;">SolutionBot</div><div style="font-size:0.74rem;opacity:0.9;">AI Problem Assistant</div></div>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <a href="/solutionbot" class="btn btn-sm" style="background:rgba(255,255,255,0.22);color:#fff;padding:5px 10px;font-size:0.75rem;">Full View</a>
              <button type="button" onclick="toggleBotDrawer(false)" style="background:none;border:none;color:#fff;font-size:1.3rem;cursor:pointer;">&times;</button>
            </div>
          </div>
          <div id="bot-drawer-messages" class="chat-messages">
            <div class="chat-bubble bot">{esc(WELCOME_BOT_MSG)}</div>
            <div style="display:flex;flex-wrap:wrap;gap:6px;">{sugg_btns}</div>
          </div>
          <form id="bot-drawer-form" class="chat-input-bar">
            <input id="bot-drawer-input" type="text" placeholder="Describe your problem or ask AI..." autocomplete="off">
            <button type="submit" class="btn btn-primary btn-sm">Send</button>
          </form>
        </aside>
        """

    def nav_cls(name: str) -> str:
        return "active" if active_nav == name else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="theme-color" content="#7138B8">
  <title>{esc(title)}</title>
  <style>{APP_CSS}</style>
</head>
<body>
  <div id="p2s-toast" class="toast"></div>
  <header class="top-header">
    <div class="container header-inner">
      <a href="/welcome" class="brand-logo">
        <svg width="34" height="34" viewBox="0 0 40 40" fill="none">
          <rect width="40" height="40" rx="12" fill="url(#p2sg)"/>
          <path d="M20 9C15.58 9 12 12.58 12 17C12 19.79 13.43 22.25 15.6 23.68V26C15.6 26.83 16.27 27.5 17.1 27.5H22.9C23.73 27.5 24.4 26.83 24.4 26V23.68C26.57 22.25 28 19.79 28 17C28 12.58 24.42 9 20 9Z" fill="#fff"/>
          <rect x="16.5" y="29" width="7" height="2.6" rx="1.3" fill="#F3EAFE"/>
          <circle cx="20" cy="17" r="2.6" fill="#7138B8"/>
          <defs><linearGradient id="p2sg" x1="0" y1="0" x2="40" y2="40"><stop offset="0%" stop-color="#7138B8"/><stop offset="100%" stop-color="#A879D8"/></linearGradient></defs>
        </svg>
        <span>Problem<span class="accent">2</span>Solution</span>
      </a>
      <nav class="desktop-nav">
        <a href="/home" class="nav-link {nav_cls('home')}">Home</a>
        <a href="/categories" class="nav-link {nav_cls('categories')}">Categories</a>
        <a href="/post-problem" class="nav-link nav-cta {nav_cls('post')}">+ Post Problem</a>
        <a href="/solutionbot" class="nav-link {nav_cls('solutionbot')}">SolutionBot</a>
        <a href="/profile" class="nav-link {nav_cls('profile')}">Profile</a>
      </nav>
      <div class="header-actions">
        <a href="/notifications" class="icon-btn" title="Notifications" aria-label="Notifications">🔔{badge_html}</a>
        {user_btn}
      </div>
    </div>
  </header>

  <main class="container main-content">{body_html}</main>

  <footer class="site-footer">
    <div class="container" style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px;">
      <div><strong style="color:var(--primary);">Problem2Solution</strong> — <em>Every Problem Deserves a Solution.</em></div>
      <div>Single-File Pure Python (Stdlib HTTP + SQLite + TF-IDF AI) • <a href="/solutionbot" style="color:var(--primary);font-weight:700;">SolutionBot</a></div>
    </div>
  </footer>

  <nav class="mobile-bottom-nav" aria-label="Android Bottom Navigation">
    <a href="/home" class="mobile-nav-item {nav_cls('home')}"><span>🏠</span><span>Home</span></a>
    <a href="/categories" class="mobile-nav-item {nav_cls('categories')}"><span>🗂️</span><span>Categories</span></a>
    <a href="/post-problem" class="mobile-nav-plus"><div class="mobile-plus-circle">+</div><span>Post (+)</span></a>
    <a href="/solutionbot" class="mobile-nav-item {nav_cls('solutionbot')}"><span>🤖</span><span>SolutionBot</span></a>
    <a href="/profile" class="mobile-nav-item {nav_cls('profile')}"><span>👤</span><span>Profile</span></a>
  </nav>
  {drawer_html}
  <script>{APP_JS}</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# HTTP Request Handler (All 10 Screens + APIs + Uploads)
# ---------------------------------------------------------------------------
class Problem2SolutionHandler(BaseHTTPRequestHandler):
    server_version = "Problem2Solution/1.0"
    def do_HEAD(self):
        self.do_GET()
    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"[P2S] {self.address_string()} - {fmt % args}\n")

    def _send_html(self, html_str: str, status: int = 200, set_cookie: str | None = None, clear_cookie: bool = False) -> None:
        data = html_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if set_cookie:
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}={set_cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600")
        elif clear_cookie:
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, obj: object, status: int = 200) -> None:
        data = json.dumps(obj, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str, set_cookie: str | None = None, clear_cookie: bool = False) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        if set_cookie:
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}={set_cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600")
        elif clear_cookie:
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0")
        self.end_headers()

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length) if length > 0 else b""

    def _current_user(self, conn: sqlite3.Connection) -> sqlite3.Row | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        jar.load(raw_cookie)
        morsel = jar.get(SESSION_COOKIE)
        if not morsel:
            return None
        uid = verify_session(morsel.value)
        if not uid:
            return None
        return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    def _unread_count(self, conn: sqlite3.Connection, user: sqlite3.Row | None) -> int:
        if not user:
            return 0
        return conn.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0", (user["id"],)).fetchone()[0]

    def _parse_url(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlparse(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    # ------------------------- GET ROUTES -------------------------
    def do_GET(self) -> None:
        path, qs = self._parse_url()

        # Uploaded images
        if path.startswith("/uploads/"):
            fname = Path(path).name
            fpath = UPLOAD_DIR / fname
            if not fpath.exists() or not fpath.is_file():
                self.send_error(404, "File not found")
                return
            mime, _ = mimetypes.guess_type(str(fpath))
            raw = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        with get_conn() as conn:
            user = self._current_user(conn)
            unread = self._unread_count(conn, user)

            if path in {"/", "/welcome"}:
                p_cnt = conn.execute("SELECT COUNT(*) FROM problems").fetchone()[0]
                s_cnt = conn.execute("SELECT COUNT(*) FROM solutions").fetchone()[0]
                body = f"""
                <section class="hero-grid">
                  <div>
                    <span class="badge badge-purple" style="margin-bottom:12px;">✨ Community Innovation + AI Discovery</span>
                    <h1 class="hero-title">Turn Real-Life Problems Into <span class="gradient-text">Impactful Solutions</span></h1>
                    <p style="font-size:1.04rem;color:var(--text-muted);margin:0 0 22px;">
                      <strong>Problem2Solution</strong> — <em>Every Problem Deserves a Solution.</em>
                      Share challenges from farms, campuses, clinics, or cities and collaborate with students, developers, and innovators—assisted by <strong>SolutionBot AI</strong>.
                    </p>
                    <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
                      <a href="/home" class="btn btn-primary">Get Started →</a>
                      <a href="/auth?tab=login" class="btn btn-outline">Login</a>
                      <a href="/auth?tab=signup" class="btn btn-secondary">Sign Up</a>
                      <a href="/auth/guest" class="btn btn-ghost">Continue as Guest</a>
                    </div>
                    <div class="stats-strip">
                      <div class="stat-box"><strong>{p_cnt}+</strong><span>Real Problems</span></div>
                      <div class="stat-box"><strong>{s_cnt}+</strong><span>Solutions Shared</span></div>
                      <div class="stat-box"><strong>9</strong><span>Categories</span></div>
                      <div class="stat-box"><strong>24/7</strong><span>SolutionBot AI</span></div>
                    </div>
                  </div>
                  <div class="soft-panel" style="padding:16px;background:linear-gradient(145deg,#F3EAFE,#FFFFFF);">
                    <svg viewBox="0 0 460 350" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="People solving problems together">
                      <rect width="460" height="350" rx="22" fill="#F8F3FF"/>
                      <path d="M125 215 Q230 110 335 215" stroke="#A879D8" stroke-width="3" stroke-dasharray="6 6"/>
                      <path d="M230 115 L230 220" stroke="#7138B8" stroke-width="2.5" stroke-dasharray="5 5"/>
                      <circle cx="230" cy="94" r="42" fill="#fff" stroke="#E8D9FA" stroke-width="2"/>
                      <circle cx="230" cy="94" r="31" fill="#7138B8"/>
                      <path d="M230 76C221 76 214 83 214 92C214 98 217 103 222 106V110H238V106C243 103 246 98 246 92C246 83 239 76 230 76Z" fill="#fff"/>
                      <rect x="64" y="192" width="110" height="118" rx="18" fill="#fff" stroke="#E8D9FA" stroke-width="2"/>
                      <circle cx="119" cy="228" r="19" fill="#7138B8"/><text x="119" y="295" text-anchor="middle" font-size="11" font-weight="700" fill="#7138B8">Student &amp; Dev</text>
                      <rect x="175" y="206" width="110" height="118" rx="18" fill="#fff" stroke="#7138B8" stroke-width="2"/>
                      <circle cx="230" cy="242" r="19" fill="#A879D8"/><text x="230" y="309" text-anchor="middle" font-size="11" font-weight="700" fill="#582699">Community</text>
                      <rect x="286" y="192" width="110" height="118" rx="18" fill="#fff" stroke="#E8D9FA" stroke-width="2"/>
                      <circle cx="341" cy="228" r="19" fill="#582699"/><text x="341" y="295" text-anchor="middle" font-size="11" font-weight="700" fill="#7138B8">Innovator &amp; AI</text>
                    </svg>
                  </div>
                </section>
                <section class="grid-3">
                  <div class="card card-hover"><span class="badge badge-purple">1. Share</span><h3>Post Real Challenges</h3><p style="color:var(--text-muted);margin:0;">Upload images, choose a category, and describe real-life problems clearly.</p></div>
                  <div class="card card-hover"><span class="badge badge-purple">2. Solve</span><h3>Co-Create Together</h3><p style="color:var(--text-muted);margin:0;">Students, farmers, and developers propose solutions, upvote, and earn points.</p></div>
                  <div class="card card-hover"><span class="badge badge-purple">3. AI Assist</span><h3>Ask SolutionBot</h3><p style="color:var(--text-muted);margin:0;">Open to everyone—even guests—for project ideas and problem statement drafting.</p></div>
                </section>
                """
                self._send_html(render_page("Problem2Solution — Every Problem Deserves a Solution", body, user, unread, "welcome"))
                return

            if path in {"/auth", "/login", "/signup", "/forgot-password"}:
                tab = "signup" if path == "/signup" else ("forgot" if path == "/forgot-password" else qs.get("tab", ["login"])[0])
                err = qs.get("error", [""])[0]
                msg = qs.get("message", [""])[0]
                err_html = f'<div class="alert alert-error">{esc(err)}</div>' if err else ""
                msg_html = f'<div class="alert alert-success">{esc(msg)}</div>' if msg else ""
                if tab == "signup":
                    form_html = """
                    <form method="post" action="/auth/signup">
                      <div class="form-group"><label class="form-label">Full Name</label><input name="name" class="form-control" required placeholder="e.g., Ananya Rao"></div>
                      <div class="form-group"><label class="form-label">Email Address</label><input name="email" type="email" class="form-control" required placeholder="ananya@college.edu"></div>
                      <div class="form-group"><label class="form-label">Password (min 6 chars)</label><input name="password" type="password" minlength="6" class="form-control" required></div>
                      <div class="form-group"><label class="form-label">Account Type</label>
                        <div class="role-grid">
                          <label class="role-option"><input type="radio" name="account_type" value="Student" checked><div class="role-card"><span>🎓</span><span>Student</span></div></label>
                          <label class="role-option"><input type="radio" name="account_type" value="Public User"><div class="role-card"><span>🤝</span><span>Public User</span></div></label>
                          <label class="role-option"><input type="radio" name="account_type" value="Innovator"><div class="role-card"><span>💡</span><span>Innovator</span></div></label>
                        </div>
                      </div>
                      <button type="submit" class="btn btn-primary" style="width:100%;">Create Account (+50 pts)</button>
                    </form>"""
                elif tab == "forgot":
                    form_html = """
                    <form method="post" action="/auth/forgot-password">
                      <div class="form-group"><label class="form-label">Registered Email</label><input name="email" type="email" class="form-control" required></div>
                      <div class="form-group"><label class="form-label">New Password (min 6 chars)</label><input name="new_password" type="password" minlength="6" class="form-control" placeholder="Enter new password"></div>
                      <button type="submit" class="btn btn-primary" style="width:100%;">Reset Password</button>
                    </form>"""
                else:
                    form_html = """
                    <form method="post" action="/auth/login">
                      <div class="form-group"><label class="form-label">Email Address</label><input name="email" type="email" class="form-control" required></div>
                      <div class="form-group"><label class="form-label">Password</label><input name="password" type="password" class="form-control" required></div>
                      <div style="display:flex;justify-content:space-between;font-size:0.85rem;margin-bottom:16px;">
                        <a href="/auth?tab=forgot" style="color:var(--primary);font-weight:700;">Forgot Password?</a>
                        <a href="/auth/guest" style="color:var(--text-muted);font-weight:600;">Continue as Guest →</a>
                      </div>
                      <button type="submit" class="btn btn-primary" style="width:100%;">Login to Dashboard</button>
                    </form>
                    <div style="margin-top:20px;padding-top:16px;border-top:1px solid var(--border);">
                      <div style="font-size:0.82rem;font-weight:700;color:var(--text-muted);text-align:center;margin-bottom:10px;">Quick One-Click Demo Accounts</div>
                      <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:8px;">
                        <form method="post" action="/auth/demo"><input type="hidden" name="role" value="owner"><button class="btn btn-secondary btn-sm" style="width:100%;">👑 Site Owner</button></form>
                        <form method="post" action="/auth/demo"><input type="hidden" name="role" value="student"><button class="btn btn-secondary btn-sm" style="width:100%;">🎓 Student</button></form>
                        <form method="post" action="/auth/demo"><input type="hidden" name="role" value="innovator"><button class="btn btn-secondary btn-sm" style="width:100%;">💡 Innovator</button></form>
                        <form method="post" action="/auth/demo"><input type="hidden" name="role" value="public"><button class="btn btn-secondary btn-sm" style="width:100%;">🤝 Public User</button></form>
                      </div>
                    </div>"""
                body = f"""
                <div style="max-width:540px;margin:10px auto;">
                  <div style="text-align:center;margin-bottom:20px;">
                    <span class="badge badge-purple">Every Problem Deserves a Solution</span>
                    <h1 style="margin:8px 0 4px;">Join Problem2Solution</h1>
                  </div>
                  <div class="card" style="padding:26px;">
                    <div class="tabs-row" style="justify-content:center;">
                      <a href="/auth?tab=login" class="tab-btn {'active' if tab=='login' else ''}">Login</a>
                      <a href="/auth?tab=signup" class="tab-btn {'active' if tab=='signup' else ''}">Sign Up</a>
                      <a href="/auth?tab=forgot" class="tab-btn {'active' if tab=='forgot' else ''}">Forgot Password</a>
                    </div>
                    {err_html}{msg_html}{form_html}
                  </div>
                </div>"""
                self._send_html(render_page("Login & Sign Up — Problem2Solution", body, user, unread, "profile"))
                return

            if path == "/auth/guest":
                self._redirect("/home", clear_cookie=True)
                return

            if path == "/logout":
                self._redirect("/welcome", clear_cookie=True)
                return

            if path == "/home":
                q = qs.get("q", [""])[0].strip()
                cat_filter = qs.get("category", [""])[0].strip()
                rows = conn.execute(
                    """SELECT p.*, u.name AS author_name, u.account_type AS author_type,
                              (SELECT COUNT(*) FROM problem_likes l WHERE l.problem_id = p.id) AS like_count,
                              (SELECT COUNT(*) FROM solutions s WHERE s.problem_id = p.id) AS sol_count,
                              (SELECT COUNT(*) FROM comments c WHERE c.problem_id = p.id) AS com_count
                       FROM problems p JOIN users u ON u.id = p.user_id
                       ORDER BY p.created_at DESC"""
                ).fetchall()

                filtered = rows
                if cat_filter in CATEGORY_NAMES:
                    filtered = [r for r in filtered if r["category"] == cat_filter]
                if q:
                    ql = q.lower()
                    filtered = [r for r in filtered if ql in r["title"].lower() or ql in r["description"].lower() or ql in r["category"].lower() or ql in (r["location"] or "").lower()]

                trending = sorted(rows, key=lambda r: (r["like_count"] * 4 + r["sol_count"] * 5 + r["views"] * 0.05), reverse=True)[:4]
                recent = filtered[:8]
                counts = {c: 0 for c in CATEGORY_NAMES}
                for r in rows:
                    if r["category"] in counts:
                        counts[r["category"]] += 1

                liked_ids = set()
                if user:
                    liked_ids = {r[0] for r in conn.execute("SELECT problem_id FROM problem_likes WHERE user_id = ?", (user["id"],)).fetchall()}

                welcome_line = f"Welcome back, {esc(user['name'])} ({esc(user['account_type'])}) 👋" if user else "Welcome to Problem2Solution, Guest Explorer 👋"
                pills = f'<a href="/home" class="category-pill {"active" if not cat_filter else ""}">All ({len(rows)})</a>' + "".join(
                    f'<a href="/home?category={urllib.parse.quote_plus(name)}" class="category-pill {"active" if cat_filter==name else ""}">{esc(name)} ({counts[name]})</a>'
                    for name, _, _ in CATEGORIES[:6]
                )

                def card_html(r: sqlite3.Row) -> str:
                    liked_cls = "active" if r["id"] in liked_ids else ""
                    return f"""
                    <article class="card card-hover problem-card">
                      <div>
                        <div style="display:flex;justify-content:space-between;gap:8px;margin-bottom:8px;">
                          <span class="badge badge-purple">{esc(r['category'])}</span>{status_badge(r['status'])}
                        </div>
                        <h3 class="problem-title"><a href="/problems/{r['id']}">{esc(r['title'])}</a></h3>
                        <p class="problem-excerpt" style="margin-top:8px;">{esc(r['description'])}</p>
                      </div>
                      <div class="problem-footer">
                        <div><strong>{esc(r['author_name'])}</strong> • {timeago(r['created_at'])}</div>
                        <div style="display:flex;gap:8px;">
                          <button type="button" class="action-pill {liked_cls}" onclick="toggleLike({r['id']}, this)" style="padding:4px 10px;font-size:0.79rem;">♥ <span class="like-count">{r['like_count']}</span></button>
                          <a href="/problems/{r['id']}" class="action-pill" style="padding:4px 10px;font-size:0.79rem;">💡 {r['sol_count']}</a>
                        </div>
                      </div>
                    </article>"""

                trending_section = ""
                if not q and not cat_filter:
                    trending_section = f'<div class="section-header"><h2 class="section-title">🔥 Trending Problems</h2><span class="badge badge-purple">Top Engaged</span></div><div class="grid-2">{"".join(card_html(r) for r in trending)}</div>'

                recent_cards = "".join(card_html(r) for r in recent) if recent else '<div class="soft-panel">No matching problems found. <a href="/post-problem" style="color:var(--primary);font-weight:700;">Post one now!</a></div>'
                body = f"""
                <section class="dashboard-banner">
                  <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px;">
                    <div><div style="font-size:0.86rem;font-weight:700;opacity:0.94;">{welcome_line}</div><h1 style="margin:4px 0 0;font-size:clamp(1.4rem,3vw,2rem);">Discover Real Problems. Co-Create Smart Solutions.</h1></div>
                    <a href="/post-problem" class="btn" style="background:#fff;color:var(--primary);">+ Post a Problem</a>
                  </div>
                  <form method="get" action="/home" class="search-bar-form">
                    <div class="search-input-wrap"><span class="search-input-icon">🔍</span><input name="q" value="{esc(q)}" placeholder="Search problems by topic, location, or keyword..."></div>
                    <button type="submit" class="btn" style="background:#2A144D;color:#fff;">Search</button>
                  </form>
                </section>
                <div class="section-header"><h2 class="section-title">Popular Categories</h2><a href="/categories" style="color:var(--primary);font-weight:700;">View all 9 →</a></div>
                <div class="category-scroll">{pills}</div>
                {trending_section}
                <div class="section-header"><h2 class="section-title">{'Search Results' if (q or cat_filter) else '🕒 Recently Posted Problems'}</h2><a href="/post-problem" style="color:var(--primary);font-weight:700;">+ Share yours</a></div>
                <div class="grid-2">{recent_cards}</div>
                """
                self._send_html(render_page("Home Dashboard — Problem2Solution", body, user, unread, "home"))
                return

            if path == "/categories":
                selected = qs.get("selected", [""])[0]
                rows = conn.execute("SELECT p.*, u.name AS author_name FROM problems p JOIN users u ON u.id = p.user_id ORDER BY p.created_at DESC").fetchall()
                counts = {c: 0 for c in CATEGORY_NAMES}
                for r in rows:
                    if r["category"] in counts:
                        counts[r["category"]] += 1
                cat_cards = "".join(
                    f"""<a href="/categories?selected={urllib.parse.quote_plus(name)}" class="card card-hover" style="{'border:2px solid var(--primary);background:var(--soft-bg-2);' if selected==name else ''}">
                      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                        <span style="font-size:1.5rem;">{emoji}</span><span class="badge badge-purple">{counts[name]} problems</span>
                      </div>
                      <h3 style="margin:0 0 6px;">{esc(name)}</h3><p style="margin:0;font-size:0.86rem;color:var(--text-muted);">{esc(desc)}</p>
                    </a>"""
                    for name, emoji, desc in CATEGORIES
                )
                filtered = [r for r in rows if r["category"] == selected] if selected in CATEGORY_NAMES else rows
                prob_cards = "".join(
                    f"""<article class="card card-hover problem-card">
                      <div><div style="display:flex;justify-content:space-between;margin-bottom:8px;"><span class="badge badge-purple">{esc(r['category'])}</span>{status_badge(r['status'])}</div>
                      <h3 class="problem-title"><a href="/problems/{r['id']}">{esc(r['title'])}</a></h3>
                      <p class="problem-excerpt" style="margin-top:8px;">{esc(r['description'])}</p></div>
                      <div class="problem-footer"><span>By <strong>{esc(r['author_name'])}</strong></span><a href="/problems/{r['id']}" style="color:var(--primary);font-weight:700;">View &amp; Solve →</a></div>
                    </article>"""
                    for r in filtered
                )
                body = f"""
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px;">
                  <div><span class="badge badge-purple">9 Innovation Domains</span><h1 style="margin:6px 0 0;">Categories</h1></div>
                  <a href="/post-problem" class="btn btn-primary btn-sm">+ Post Problem</a>
                </div>
                <div class="grid-3" style="margin-bottom:26px;">{cat_cards}</div>
                <div class="section-header"><h2 class="section-title">{esc(selected) if selected else 'All Category'} Problems ({len(filtered)})</h2></div>
                <div class="grid-2">{prob_cards}</div>
                """
                self._send_html(render_page("Categories — Problem2Solution", body, user, unread, "categories"))
                return

            if path == "/post-problem":
                pre_title = qs.get("title", [""])[0]
                pre_cat = qs.get("category", ["Technology"])[0]
                pre_desc = qs.get("description", [""])[0]
                err = qs.get("error", [""])[0]
                warn = "" if user else '<div class="alert alert-info">You are in Guest mode. <a href="/auth?tab=login" style="text-decoration:underline;">Log in</a> to publish your problem!</div>'
                err_html = f'<div class="alert alert-error">{esc(err)}</div>' if err else ""
                opts = "".join(f'<option value="{esc(c)}" {"selected" if c==pre_cat else ""}>{esc(c)}</option>' for c in CATEGORY_NAMES)
                body = f"""
                <div style="max-width:700px;margin:0 auto;">
                  <span class="badge badge-purple">+25 Impact Points</span>
                  <h1 style="margin:8px 0 14px;">Post a Real-Life Problem</h1>
                  {warn}{err_html}
                  <div class="card" style="padding:24px;">
                    <form method="post" action="/post-problem" enctype="multipart/form-data">
                      <div class="form-group"><label class="form-label">Problem Title *</label><input name="title" class="form-control" value="{esc(pre_title)}" required minlength="5"></div>
                      <div class="grid-2">
                        <div class="form-group"><label class="form-label">Select Category *</label><select name="category" class="form-control">{opts}</select></div>
                        <div class="form-group"><label class="form-label">Location (Optional)</label><input name="location" class="form-control" placeholder="e.g., Hyderabad, India"></div>
                      </div>
                      <div class="form-group"><label class="form-label">Detailed Description *</label><textarea name="description" class="form-control" rows="6" required minlength="15">{esc(pre_desc)}</textarea></div>
                      <div class="form-group"><label class="form-label">Upload Images (Optional)</label><input name="images" type="file" accept="image/*" multiple class="form-control" onchange="previewSelectedImages(this,'p-prev')"><div id="p-prev" class="preview-grid"></div></div>
                      <button type="submit" class="btn btn-primary">Submit Problem</button>
                    </form>
                  </div>
                </div>"""
                self._send_html(render_page("Post a Problem — Problem2Solution", body, user, unread, "post"))
                return

            m_det = re.fullmatch(r"/problems/(\d+)", path)
            if m_det:
                pid = int(m_det.group(1))
                prob = conn.execute(
                    """SELECT p.*, u.name AS author_name, u.account_type AS author_type, u.points AS author_points, u.is_owner AS author_owner
                       FROM problems p JOIN users u ON u.id = p.user_id WHERE p.id = ?""",
                    (pid,),
                ).fetchone()
                if not prob:
                    self.send_error(404, "Problem not found")
                    return
                conn.execute("UPDATE problems SET views = views + 1 WHERE id = ?", (pid,))
                conn.commit()
                like_cnt = conn.execute("SELECT COUNT(*) FROM problem_likes WHERE problem_id = ?", (pid,)).fetchone()[0]
                user_liked = bool(user and conn.execute("SELECT 1 FROM problem_likes WHERE problem_id = ? AND user_id = ?", (pid, user["id"])).fetchone())
                sols = conn.execute(
                    """SELECT s.*, u.name AS author_name, u.account_type AS author_type,
                              (SELECT COUNT(*) FROM solution_upvotes v WHERE v.solution_id = s.id) AS up_cnt
                       FROM solutions s JOIN users u ON u.id = s.user_id
                       WHERE s.problem_id = ? ORDER BY s.is_accepted DESC, up_cnt DESC, s.created_at DESC""",
                    (pid,),
                ).fetchall()
                coms = conn.execute(
                    "SELECT c.*, u.name AS author_name, u.account_type AS author_type FROM comments c JOIN users u ON u.id = c.user_id WHERE c.problem_id = ? ORDER BY c.created_at ASC",
                    (pid,),
                ).fetchall()
                can_manage = bool(user and (user["id"] == prob["user_id"] or user["is_owner"]))
                imgs_html = "".join(f'<img src="{esc(u)}" style="max-height:240px;border-radius:12px;border:1px solid var(--border);">' for u in (prob["image_urls"] or "").split("|") if u)
                manage_html = f'<form method="post" action="/problems/{pid}/delete" onsubmit="return confirm(\'Delete problem?\')"><button class="btn btn-danger btn-sm">Delete</button></form>' if can_manage else ""
                sols_html = "".join(
                    f"""<div class="card" style="{'border:2px solid #15803D;' if s['is_accepted'] else ''}">
                      <div style="display:flex;justify-content:space-between;margin-bottom:6px;">
                        <strong>{esc(s['author_name'])} <span class="badge badge-secondary">{esc(s['author_type'])}</span></strong>
                        {'<span class="badge badge-solved">✓ Accepted Solution</span>' if s['is_accepted'] else ''}
                      </div>
                      <h3 style="margin:6px 0;">{esc(s['title'])}</h3>
                      <p style="white-space:pre-line;margin:0 0 12px;">{esc(s['description'])}</p>
                      <div style="display:flex;justify-content:space-between;align-items:center;">
                        <button type="button" class="action-pill" onclick="toggleSolutionUpvote({s['id']}, this)">▲ Helpful (<span class="upvote-count">{s['up_cnt']}</span>)</button>
                        {f'<form method="post" action="/solutions/{s["id"]}/accept"><button class="btn btn-secondary btn-sm">✓ Mark Accepted (+100 pts)</button></form>' if can_manage and not s['is_accepted'] else ''}
                      </div>
                    </div>"""
                    for s in sols
                ) or '<div class="soft-panel">No solutions yet. Be the first to solve it!</div>'
                coms_html = "".join(
                    f'<div style="padding:10px 14px;background:var(--soft-bg-2);border-radius:12px;border:1px solid var(--border);"><strong>{esc(c["author_name"])}</strong> <span style="font-size:0.78rem;color:var(--text-muted);">• {timeago(c["created_at"])}</span><div>{esc(c["content"])}</div></div>'
                    for c in coms
                )
                comm_form = f'<form method="post" action="/problems/{pid}/comment" style="margin-bottom:14px;"><textarea name="content" class="form-control" rows="2" placeholder="Add a comment..." required></textarea><button class="btn btn-primary btn-sm" style="margin-top:8px;">Post Comment</button></form>' if user else '<div class="alert alert-info"><a href="/auth?tab=login" style="text-decoration:underline;">Log in</a> to comment.</div>'
                body = f"""
                <a href="/home" style="color:var(--primary);font-weight:700;">← Back to Home</a>
                <article class="card" style="margin:14px 0 22px;padding:24px;">
                  <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
                    <div><span class="badge badge-purple">{esc(prob['category'])}</span> {status_badge(prob['status'])}</div>
                    <span style="font-size:0.82rem;color:var(--text-muted);">👁️ {prob['views']+1} views • {timeago(prob['created_at'])}</span>
                  </div>
                  <h1 style="margin:0 0 12px;">{esc(prob['title'])}</h1>
                  <div style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;background:var(--soft-bg-2);border-radius:12px;margin-bottom:16px;">
                    <div><strong>{esc(prob['author_name'])}</strong> ({esc(prob['author_type'])}) • ⭐ {prob['author_points']} pts</div>
                    {manage_html}
                  </div>
                  <p style="white-space:pre-line;line-height:1.7;">{esc(prob['description'])}</p>
                  <div class="preview-grid">{imgs_html}</div>
                  <div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px;padding-top:16px;border-top:1px solid var(--border);margin-top:16px;">
                    <div style="display:flex;gap:8px;flex-wrap:wrap;">
                      <button type="button" class="action-pill {'active' if user_liked else ''}" onclick="toggleLike({pid}, this)">♥ Like (<span class="like-count">{like_cnt}</span>)</button>
                      <button type="button" class="action-pill" onclick="shareProblem('{esc(prob['title'])}', '/problems/{pid}')">🔗 Share</button>
                      <a href="/solutionbot?q={urllib.parse.quote_plus(prob['title'])}" class="action-pill">🤖 Ask SolutionBot</a>
                    </div>
                    <a href="/problems/{pid}/solve" class="btn btn-primary">+ Add Solution</a>
                  </div>
                </article>
                <div class="section-header"><h2 class="section-title">💡 Available Solutions ({len(sols)})</h2></div>
                <div style="display:flex;flex-direction:column;gap:12px;margin-bottom:24px;">{sols_html}</div>
                <section class="card"><h2>💬 Comments ({len(coms)})</h2>{comm_form}<div style="display:flex;flex-direction:column;gap:10px;">{coms_html}</div></section>
                """
                self._send_html(render_page(f"{prob['title']} — Problem2Solution", body, user, unread, "home"))
                return

            m_solve = re.fullmatch(r"/problems/(\d+)/solve", path)
            if m_solve:
                pid = int(m_solve.group(1))
                prob = conn.execute("SELECT * FROM problems WHERE id = ?", (pid,)).fetchone()
                if not prob:
                    self.send_error(404, "Problem not found")
                    return
                warn = "" if user else '<div class="alert alert-info">Please <a href="/auth?tab=login" style="text-decoration:underline;">log in</a> to submit your solution.</div>'
                body = f"""
                <div style="max-width:700px;margin:0 auto;">
                  <a href="/problems/{pid}" style="color:var(--primary);font-weight:700;">← Back to Problem</a>
                  <div class="soft-panel" style="margin:14px 0;"><strong>Solving:</strong> {esc(prob['title'])}</div>
                  {warn}
                  <div class="card" style="padding:24px;">
                    <h1 style="margin-top:0;">Submit a Solution (+40 pts)</h1>
                    <form method="post" action="/problems/{pid}/solve" enctype="multipart/form-data">
                      <div class="form-group"><label class="form-label">Solution Title *</label><input name="title" class="form-control" required minlength="4"></div>
                      <div class="form-group"><label class="form-label">Solution Description &amp; Steps *</label><textarea name="description" class="form-control" rows="6" required minlength="15"></textarea></div>
                      <div class="form-group"><label class="form-label">Supporting Images (Optional)</label><input name="images" type="file" accept="image/*" multiple class="form-control" onchange="previewSelectedImages(this,'s-prev')"><div id="s-prev" class="preview-grid"></div></div>
                      <button type="submit" class="btn btn-primary">Submit Solution</button>
                    </form>
                  </div>
                </div>"""
                self._send_html(render_page("Submit a Solution — Problem2Solution", body, user, unread, "home"))
                return

            if path == "/solutionbot":
                init_q = qs.get("q", [""])[0]
                sugg = "".join(f'<button type="button" class="chip-btn" onclick="sendBotMessage(\'{esc(q)}\', \'bot-page-messages\', null)">✨ {esc(q)}</button>' for q in SUGGESTED_QUESTIONS)
                body = f"""
                <div class="bot-shell">
                  <aside class="card" style="height:fit-content;">
                    <div style="text-align:center;padding-bottom:14px;border-bottom:1px solid var(--border);">
                      <div style="width:84px;height:84px;margin:0 auto 10px;border-radius:24px;background:linear-gradient(135deg,#7138B8,#A879D8);display:flex;align-items:center;justify-content:center;font-size:2.4rem;">🤖</div>
                      <span class="badge badge-purple">Open to Everyone • Even Guests</span>
                      <h1 style="margin:8px 0 4px;font-size:1.3rem;">SolutionBot AI</h1>
                      <p style="margin:0;font-size:0.84rem;color:var(--text-muted);">Pure-Python TF-IDF Similarity &amp; Innovation Assistant</p>
                    </div>
                    <div style="margin-top:14px;display:flex;flex-direction:column;gap:8px;">{sugg}</div>
                  </aside>
                  <section class="chat-window">
                    <div class="chat-header"><strong>🤖 SolutionBot</strong><a href="/post-problem" class="btn btn-sm" style="background:#fff;color:var(--primary);">+ Post Problem</a></div>
                    <div id="bot-page-messages" class="chat-messages"><div class="chat-bubble bot">{esc(WELCOME_BOT_MSG)}</div></div>
                    <form id="bot-page-form" class="chat-input-bar" data-initial-query="{esc(init_q)}">
                      <input id="bot-page-input" placeholder="Tell me your problem or ask for project ideas..." required>
                      <button type="submit" class="btn btn-primary btn-sm">Send →</button>
                    </form>
                  </section>
                </div>"""
                self._send_html(render_page("SolutionBot AI — Problem2Solution", body, user, unread, "solutionbot"))
                return

            if path == "/profile":
                if not user:
                    body = '<div class="card" style="max-width:520px;margin:20px auto;text-align:center;padding:30px;"><h1>Guest Mode Active</h1><p style="color:var(--text-muted);">Log in or sign up to view your problems, solutions, points, and achievements.</p><a href="/auth?tab=login" class="btn btn-primary">Login / Sign Up</a></div>'
                    self._send_html(render_page("Profile — Problem2Solution", body, user, unread, "profile"))
                    return
                tab = qs.get("tab", ["problems"])[0]
                my_probs = conn.execute("SELECT * FROM problems WHERE user_id = ? ORDER BY created_at DESC", (user["id"],)).fetchall()
                my_sols = conn.execute("SELECT s.*, p.title AS prob_title FROM solutions s JOIN problems p ON p.id = s.problem_id WHERE s.user_id = ? ORDER BY s.created_at DESC", (user["id"],)).fetchall()
                owner_tab = f'<a href="/profile?tab=owner" class="tab-btn {"active" if tab=="owner" else ""}">👑 Site Owner Console</a>' if user["is_owner"] else ""
                if tab == "solutions":
                    tab_body = "".join(f'<div class="card" style="margin-bottom:10px;"><span class="badge badge-secondary">{esc(s["prob_title"])}</span><h3><a href="/problems/{s["problem_id"]}" style="color:var(--primary);">{esc(s["title"])}</a></h3><p style="margin:0;color:var(--text-muted);">{esc(s["description"][:180])}</p></div>' for s in my_sols) or '<div class="soft-panel">No solutions submitted yet.</div>'
                elif tab == "achievements":
                    badges = [
                        ("🚀 Community Pioneer", "Joined Problem2Solution", True),
                        ("💡 Problem Spotter", "Posted at least 1 problem", len(my_probs) >= 1),
                        ("🛠️ Solution Architect", "Submitted at least 1 solution", len(my_sols) >= 1),
                        ("👑 AIML Changemaker", "Reached 250+ Impact Points", user["points"] >= 250),
                    ]
                    tab_body = '<div class="grid-2">' + "".join(f'<div class="card"><strong>{t}</strong><p style="color:var(--text-muted);margin:6px 0;">{d}</p><span class="badge {"badge-solved" if ok else "badge-secondary"}">{"Unlocked" if ok else "Locked"}</span></div>' for t, d, ok in badges) + '</div>'
                elif tab == "settings":
                    opts = "".join(f'<option value="{r}" {"selected" if user["account_type"]==r else ""}>{r}</option>' for r in ACCOUNT_TYPES)
                    tab_body = f'<div class="card" style="max-width:560px;"><form method="post" action="/profile/settings"><div class="form-group"><label class="form-label">Name</label><input name="name" class="form-control" value="{esc(user["name"])}" required></div><div class="form-group"><label class="form-label">Account Type</label><select name="account_type" class="form-control">{opts}</select></div><div class="form-group"><label class="form-label">Location</label><input name="location" class="form-control" value="{esc(user["location"])}"></div><div class="form-group"><label class="form-label">Bio</label><textarea name="bio" class="form-control">{esc(user["bio"])}</textarea></div><button class="btn btn-primary">Save Settings</button></form></div>'
                elif tab == "owner" and user["is_owner"]:
                    all_p = conn.execute("SELECT p.*, u.name AS author_name FROM problems p JOIN users u ON u.id = p.user_id ORDER BY p.created_at DESC").fetchall()
                    rows_html = "".join(f'<tr><td style="padding:8px;"><a href="/problems/{p["id"]}" style="color:var(--primary);font-weight:700;">{esc(p["title"])}</a></td><td style="padding:8px;">{esc(p["category"])}</td><td style="padding:8px;">{esc(p["author_name"])}</td><td style="padding:8px;"><form method="post" action="/problems/{p["id"]}/delete"><button class="btn btn-danger btn-sm">Remove</button></form></td></tr>' for p in all_p)
                    tab_body = f'<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;"><h2 style="margin:0;">👑 Site Owner Management Console</h2><a href="/owner/export.json" class="btn btn-secondary btn-sm">⬇ Export JSON</a></div><table style="width:100%;border-collapse:collapse;">{rows_html}</table></div>'
                else:
                    tab_body = '<div class="grid-2">' + ("".join(f'<div class="card"><h3><a href="/problems/{p["id"]}">{esc(p["title"])}</a></h3><span class="badge badge-purple">{esc(p["category"])}</span></div>' for p in my_probs) or '<div class="soft-panel">No problems posted yet.</div>') + '</div>'

                body = f"""
                <section class="card" style="margin-bottom:20px;background:linear-gradient(135deg,#fff 60%,#F3EAFE 100%);">
                  <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px;">
                    <div><h1 style="margin:0;">{esc(user['name'])}</h1><span class="badge badge-purple">{esc(user['account_type'])}</span> {'<span class="badge badge-owner">👑 Site Owner</span>' if user['is_owner'] else ''}<p style="color:var(--text-muted);margin:8px 0 0;">{esc(user['bio'])}</p></div>
                    <div style="text-align:right;"><div class="soft-panel" style="padding:10px 18px;"><strong>⭐ {user['points']} Points</strong></div><a href="/logout" class="btn btn-ghost btn-sm" style="color:var(--danger);margin-top:6px;">Logout</a></div>
                  </div>
                </section>
                <div class="tabs-row">
                  <a href="/profile?tab=problems" class="tab-btn {'active' if tab=='problems' else ''}">Problems ({len(my_probs)})</a>
                  <a href="/profile?tab=solutions" class="tab-btn {'active' if tab=='solutions' else ''}">Solutions ({len(my_sols)})</a>
                  <a href="/profile?tab=achievements" class="tab-btn {'active' if tab=='achievements' else ''}">Achievements</a>
                  <a href="/profile?tab=settings" class="tab-btn {'active' if tab=='settings' else ''}">Settings</a>
                  {owner_tab}
                </div>
                {tab_body}"""
                self._send_html(render_page("User Profile — Problem2Solution", body, user, unread, "profile"))
                return

            if path == "/notifications":
                if not user:
                    body = '<div class="soft-panel" style="text-align:center;"><h2>Notifications</h2><p>Log in to see new solutions, comments, likes, and achievements.</p><a href="/auth?tab=login" class="btn btn-primary btn-sm">Login</a></div>'
                else:
                    notifs = conn.execute("SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC", (user["id"],)).fetchall()
                    icons = {"solution": "💡", "comment": "💬", "like": "♥", "update": "📢", "achievement": "🏆"}
                    cards = "".join(
                        f'<div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px;{"border-left:4px solid var(--primary);" if not n["is_read"] else ""}"><div><strong>{icons.get(n["notif_type"],"🔔")} {esc(n["title"])}</strong><p style="margin:4px 0;color:var(--text-muted);">{esc(n["message"])}</p><span style="font-size:0.78rem;color:var(--text-muted);">{timeago(n["created_at"])}</span></div><form method="post" action="/notifications/{n["id"]}/read"><button class="btn btn-secondary btn-sm">View →</button></form></div>'
                        for n in notifs
                    ) or '<div class="soft-panel">No notifications yet.</div>'
                    body = f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;"><h1 style="margin:0;">Notifications</h1><form method="post" action="/notifications/read-all"><button class="btn btn-secondary btn-sm">✓ Mark All Read</button></form></div>{cards}'
                self._send_html(render_page("Notifications — Problem2Solution", body, user, unread, "notifications"))
                return

            if path == "/api/health":
                p_cnt = conn.execute("SELECT COUNT(*) FROM problems").fetchone()[0]
                self._send_json({"status": "ok", "mode": "single-file-stdlib", "problems": p_cnt})
                return

            if path == "/owner/export.json":
                if not user or not user["is_owner"]:
                    self._send_json({"error": "Site Owner access required"}, status=403)
                    return
                probs = [dict(r) for r in conn.execute("SELECT id, title, category, status, location FROM problems").fetchall()]
                self._send_json({"platform": "Problem2Solution", "owner": user["email"], "problems": probs})
                return

            self.send_error(404, "Page not found")

    # ------------------------- POST ROUTES -------------------------
    def do_POST(self) -> None:
        path, _ = self._parse_url()
        raw_body = self._read_body()
        ctype = self.headers.get("Content-Type", "")

        with get_conn() as conn:
            user = self._current_user(conn)

            if path == "/api/solutionbot":
                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    payload = {}
                self._send_json(generate_bot_reply(payload.get("message", ""), conn))
                return

            if "multipart/form-data" in ctype:
                fields, files = parse_multipart(raw_body, ctype)
                form = {k: v[0] for k, v in fields.items()}
            else:
                parsed = urllib.parse.parse_qs(raw_body.decode("utf-8", errors="replace"))
                form = {k: v[0] for k, v in parsed.items()}
                files = {}

            if path == "/auth/login":
                email = form.get("email", "").strip().lower()
                pw = form.get("password", "")
                row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
                if not row or not verify_password(pw, row["password_hash"]):
                    self._redirect("/auth?tab=login&error=Invalid+email+or+password")
                    return
                self._redirect("/home", set_cookie=sign_session(row["id"]))
                return

            if path == "/auth/signup":
                name = form.get("name", "").strip()
                email = form.get("email", "").strip().lower()
                pw = form.get("password", "")
                role = form.get("account_type", "Student")
                if role not in ACCOUNT_TYPES:
                    role = "Student"
                if not name or not email or len(pw) < 6:
                    self._redirect("/auth?tab=signup&error=Enter+valid+name,+email,+and+6%2B+char+password")
                    return
                if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                    self._redirect("/auth?tab=signup&error=Email+already+registered")
                    return
                cur = conn.execute(
                    "INSERT INTO users (name, email, password_hash, account_type, points, created_at) VALUES (?, ?, ?, ?, 50, ?)",
                    (name, email, hash_password(pw), role, utc_iso()),
                )
                uid = cur.lastrowid
                conn.execute(
                    "INSERT INTO notifications (user_id, notif_type, title, message, link_url, created_at) VALUES (?, 'achievement', 'Welcome to Problem2Solution!', 'You earned +50 starter Impact Points.', '/profile', ?)",
                    (uid, utc_iso()),
                )
                conn.commit()
                self._redirect("/home", set_cookie=sign_session(uid))
                return

            if path == "/auth/demo":
                role_map = {
                    "owner": "owner@problem2solution.in",
                    "student": "student@problem2solution.in",
                    "innovator": "innovator@problem2solution.in",
                    "public": "citizen@problem2solution.in",
                }
                row = conn.execute("SELECT * FROM users WHERE email = ?", (role_map.get(form.get("role", "student"), "student@problem2solution.in"),)).fetchone()
                if row:
                    self._redirect("/home", set_cookie=sign_session(row["id"]))
                    return
                self._redirect("/auth?tab=login")
                return

            if path == "/auth/forgot-password":
                email = form.get("email", "").strip().lower()
                new_pw = form.get("new_password", "").strip()
                row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
                if not row or len(new_pw) < 6:
                    self._redirect("/auth?tab=forgot&error=Invalid+email+or+password+too+short")
                    return
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_pw), row["id"]))
                conn.commit()
                self._redirect("/auth?tab=login&message=Password+updated+successfully")
                return

            if path == "/post-problem":
                if not user:
                    self._redirect("/auth?tab=login&error=Please+log+in+to+post+a+problem")
                    return
                title = form.get("title", "").strip()
                desc = form.get("description", "").strip()
                cat = form.get("category", "Others")
                loc = form.get("location", "").strip()
                if cat not in CATEGORY_NAMES:
                    cat = "Others"
                if len(title) < 5 or len(desc) < 15:
                    self._redirect("/post-problem?error=Please+enter+a+title+and+detailed+description")
                    return
                saved_imgs = save_uploaded_files(files.get("images", []))
                cur = conn.execute(
                    "INSERT INTO problems (title, description, category, location, image_urls, status, user_id, created_at) VALUES (?, ?, ?, ?, ?, 'Open', ?, ?)",
                    (title, desc, cat, loc, "|".join(saved_imgs), user["id"], utc_iso()),
                )
                pid = cur.lastrowid
                conn.execute("UPDATE users SET points = points + 25 WHERE id = ?", (user["id"],))
                conn.execute(
                    "INSERT INTO notifications (user_id, notif_type, title, message, link_url, created_at) VALUES (?, 'update', 'Problem Published (+25 pts)', ?, ?, ?)",
                    (user["id"], f"Your problem '{title}' is live!", f"/problems/{pid}", utc_iso()),
                )
                conn.commit()
                self._redirect(f"/problems/{pid}")
                return

            m_like = re.fullmatch(r"/problems/(\d+)/like", path)
            if m_like:
                if not user:
                    self._send_json({"error": "Login required"}, status=401)
                    return
                pid = int(m_like.group(1))
                exists = conn.execute("SELECT 1 FROM problem_likes WHERE problem_id = ? AND user_id = ?", (pid, user["id"])).fetchone()
                if exists:
                    conn.execute("DELETE FROM problem_likes WHERE problem_id = ? AND user_id = ?", (pid, user["id"]))
                    liked = False
                else:
                    conn.execute("INSERT INTO problem_likes (problem_id, user_id, created_at) VALUES (?, ?, ?)", (pid, user["id"], utc_iso()))
                    liked = True
                conn.commit()
                cnt = conn.execute("SELECT COUNT(*) FROM problem_likes WHERE problem_id = ?", (pid,)).fetchone()[0]
                self._send_json({"liked": liked, "like_count": cnt})
                return

            m_comm = re.fullmatch(r"/problems/(\d+)/comment", path)
            if m_comm:
                if not user:
                    self._redirect("/auth?tab=login")
                    return
                pid = int(m_comm.group(1))
                content = form.get("content", "").strip()
                if content:
                    conn.execute("INSERT INTO comments (content, problem_id, user_id, created_at) VALUES (?, ?, ?, ?)", (content, pid, user["id"], utc_iso()))
                    conn.execute("UPDATE users SET points = points + 10 WHERE id = ?", (user["id"],))
                    conn.commit()
                self._redirect(f"/problems/{pid}")
                return

            m_solve = re.fullmatch(r"/problems/(\d+)/solve", path)
            if m_solve:
                if not user:
                    self._redirect("/auth?tab=login")
                    return
                pid = int(m_solve.group(1))
                title = form.get("title", "").strip()
                desc = form.get("description", "").strip()
                if len(title) >= 4 and len(desc) >= 15:
                    imgs = save_uploaded_files(files.get("images", []))
                    conn.execute(
                        "INSERT INTO solutions (title, description, image_urls, problem_id, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (title, desc, "|".join(imgs), pid, user["id"], utc_iso()),
                    )
                    conn.execute("UPDATE problems SET status = 'In Progress' WHERE id = ? AND status = 'Open'", (pid,))
                    conn.execute("UPDATE users SET points = points + 40 WHERE id = ?", (user["id"],))
                    conn.commit()
                self._redirect(f"/problems/{pid}")
                return

            m_del = re.fullmatch(r"/problems/(\d+)/delete", path)
            if m_del:
                pid = int(m_del.group(1))
                prob = conn.execute("SELECT * FROM problems WHERE id = ?", (pid,)).fetchone()
                if prob and user and (user["id"] == prob["user_id"] or user["is_owner"]):
                    conn.execute("DELETE FROM problems WHERE id = ?", (pid,))
                    conn.commit()
                self._redirect("/home")
                return

            m_up = re.fullmatch(r"/solutions/(\d+)/upvote", path)
            if m_up:
                if not user:
                    self._send_json({"error": "Login required"}, status=401)
                    return
                sid = int(m_up.group(1))
                exists = conn.execute("SELECT 1 FROM solution_upvotes WHERE solution_id = ? AND user_id = ?", (sid, user["id"])).fetchone()
                if exists:
                    conn.execute("DELETE FROM solution_upvotes WHERE solution_id = ? AND user_id = ?", (sid, user["id"]))
                    up = False
                else:
                    conn.execute("INSERT INTO solution_upvotes (solution_id, user_id, created_at) VALUES (?, ?, ?)", (sid, user["id"], utc_iso()))
                    up = True
                conn.commit()
                cnt = conn.execute("SELECT COUNT(*) FROM solution_upvotes WHERE solution_id = ?", (sid,)).fetchone()[0]
                self._send_json({"upvoted": up, "upvote_count": cnt})
                return

            m_acc = re.fullmatch(r"/solutions/(\d+)/accept", path)
            if m_acc:
                sid = int(m_acc.group(1))
                row = conn.execute("SELECT s.*, p.user_id AS p_owner FROM solutions s JOIN problems p ON p.id = s.problem_id WHERE s.id = ?", (sid,)).fetchone()
                if row and user and (user["id"] == row["p_owner"] or user["is_owner"]):
                    conn.execute("UPDATE solutions SET is_accepted = 1 WHERE id = ?", (sid,))
                    conn.execute("UPDATE problems SET status = 'Solved' WHERE id = ?", (row["problem_id"],))
                    conn.execute("UPDATE users SET points = points + 100 WHERE id = ?", (row["user_id"],))
                    conn.commit()
                    self._redirect(f"/problems/{row['problem_id']}")
                    return
                self._redirect("/home")
                return

            if path == "/profile/settings":
                if user:
                    name = form.get("name", user["name"]).strip() or user["name"]
                    role = form.get("account_type", user["account_type"])
                    if role not in ACCOUNT_TYPES:
                        role = user["account_type"]
                    conn.execute(
                        "UPDATE users SET name = ?, account_type = ?, location = ?, bio = ? WHERE id = ?",
                        (name, role, form.get("location", "").strip(), form.get("bio", "").strip(), user["id"]),
                    )
                    conn.commit()
                self._redirect("/profile?tab=settings")
                return

            if path == "/notifications/read-all" and user:
                conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user["id"],))
                conn.commit()
                self._redirect("/notifications")
                return

            m_nread = re.fullmatch(r"/notifications/(\d+)/read", path)
            if m_nread and user:
                nid = int(m_nread.group(1))
                n = conn.execute("SELECT link_url FROM notifications WHERE id = ? AND user_id = ?", (nid, user["id"])).fetchone()
                conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?", (nid, user["id"]))
                conn.commit()
                self._redirect(n["link_url"] if n else "/notifications")
                return

            self.send_error(404, "Endpoint not found")



def main():
    init_db()

    host = "0.0.0.0"
    port = int(os.environ.get("PORT", 8000))

    server = ThreadingHTTPServer(
        (host, port),
        Problem2SolutionHandler
    )

    print(f"Problem2Solution running at http://{host}:{port}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Shutting down Problem2Solution.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
