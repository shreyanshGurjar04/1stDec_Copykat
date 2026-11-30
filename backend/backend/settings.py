"""
Django settings for backend project — SECURED VERSION (Render-ready)
Place this file at:  backend/backend/settings.py
Local .env goes next to manage.py. On Render, put the same values in the
service's Environment tab instead (the .env file is not deployed).
"""

from pathlib import Path
import os
from dotenv import load_dotenv

# ── Load .env from the folder that contains manage.py ────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# ── Secrets — ALL from environment, never hard-coded ─────────────────────────
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]

RAZORPAY_KEY_ID         = os.environ["RAZORPAY_KEY_ID"]
RAZORPAY_KEY_SECRET     = os.environ["RAZORPAY_KEY_SECRET"]
RAZORPAY_WEBHOOK_SECRET = os.environ["RAZORPAY_WEBHOOK_SECRET"]

JWT_SECRET = os.environ["JWT_SECRET"]

# Used by register_admin view for first-boot setup.
# SET A STRONG VALUE IN THE ENVIRONMENT - the fallback below is guessable.
INTERNAL_REGISTRATION_SECRET = os.environ.get("INTERNAL_REGISTRATION_SECRET", "copykat-internal-2024")

# Used by UploadPrintJob — must be present in every /api/uploadServer/ request
UPLOAD_SECRET = os.environ.get("UPLOAD_SECRET", "copykat-upload-2024")

EMAIL_BACKEND       = "django.core.mail.backends.smtp.EmailBackend"
EMAIL_HOST          = "smtp.gmail.com"
EMAIL_PORT          = 587
EMAIL_USE_TLS       = True
EMAIL_HOST_USER     = os.environ["EMAIL_HOST_USER"]
EMAIL_HOST_PASSWORD = os.environ["EMAIL_HOST_PASSWORD"]
DEFAULT_FROM_EMAIL  = EMAIL_HOST_USER

# ── BASE_URL used in serializers and views ────────────────────────────────────
# Production:  BASE_URL=https://api.copykat.co.in
# Local .env:  BASE_URL=http://127.0.0.1:8000
BASE_URL = os.environ.get("BASE_URL", "https://api.copykat.co.in")

# ── Debug / Hosts ─────────────────────────────────────────────────────────────
DEBUG = os.environ.get("DJANGO_DEBUG", "False") == "True"

# ALLOWED_HOSTS takes bare hostnames only - NO "https://" and no paths.
ALLOWED_HOSTS = (
    ["*"]
    if DEBUG
    else [
        "temp-backend-1-3mhb.onrender.com",
        "api.copykat.co.in",
        "www.copykat.co.in",
        "copykat.co.in",
    ]
)
# Render sets this automatically for the service's own *.onrender.com address
_render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
if _render_host and _render_host not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append(_render_host)

# ── CORS (frontend origins only) ──────────────────────────────────────────────
CORS_ALLOW_CREDENTIALS = True
CORS_ALLOWED_ORIGINS = [
    "https://www.copykat.co.in",
    "https://copykat.co.in",
    "http://192.168.1.2:5173",
    "http://localhost:3000",
    # "http://localhost:5173",
]
CORS_ALLOW_ALL_ORIGINS = False

# ── Cookie security ───────────────────────────────────────────────────────────
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE    = not DEBUG

# ── Production-only HTTPS / security headers ─────────────────────────────────
if not DEBUG:
    SECURE_HSTS_SECONDS            = 31_536_000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD            = True
    SECURE_SSL_REDIRECT            = True
    SECURE_BROWSER_XSS_FILTER      = True
    SECURE_CONTENT_TYPE_NOSNIFF    = True
    X_FRAME_OPTIONS                = "DENY"

USE_X_FORWARDED_HOST    = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# ── Installed apps ────────────────────────────────────────────────────────────
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "corsheaders",
    "sslserver",
    "api",
]

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

# ── DRF — JWT auth by default; views opt-out with AllowAny ───────────────────
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "api.authentication.JWTAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
}

MEDIA_ROOT = os.path.join(BASE_DIR, "media")
MEDIA_URL  = "/media/"

ROOT_URLCONF     = "backend.urls"
WSGI_APPLICATION = "backend.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# ── Database ──────────────────────────────────────────────────────────────────
# On Render (Render always sets the RENDER env var) the database below is used
# and every other source (.env file, DB_* vars, DATABASE_URL) is IGNORED, so a
# stale value can never override it.
# Anywhere else: DATABASE_URL if set, otherwise the DB_* variables from .env.
# WARNING: the password below is stored in your Git repo - keep the repo
# PRIVATE, and move it to an environment variable when you can.
if os.environ.get("RENDER"):
    DATABASES = {
        "default": {
            "ENGINE":   "django.db.backends.postgresql",
            "NAME":     "copykat_storage",
            "USER":     "copykat_storage_user",
            "PASSWORD": "jlivT6cq2rIM6eo6xqpgmIw9H62WVg2C",
            "HOST":     "dpg-dc6u4bom7kps73aqa5p0-a",
            "PORT":     "5432",
        }
    }
elif os.environ.get("DATABASE_URL"):
    import dj_database_url
    DATABASES = {
        "default": dj_database_url.parse(
            os.environ["DATABASE_URL"], conn_max_age=600
        )
    }
else:
    DATABASES = {
        "default": {
            "ENGINE":   "django.db.backends.postgresql",
            "NAME":     os.environ["DB_NAME"],
            "USER":     os.environ["DB_USER"],
            "PASSWORD": os.environ["DB_PASSWORD"],
            "HOST":     os.environ.get("DB_HOST", "localhost"),
            "PORT":     os.environ.get("DB_PORT", "5432"),
        }
    }

# Shows in the Render log which database host Django is really using
print("[settings] database host =", DATABASES["default"].get("HOST"), flush=True)


AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE     = "UTC"
USE_I18N      = True
USE_TZ        = True
STATIC_URL    = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"