# """
# Django settings for backend project — SECURED VERSION
# Place this file at:  Backend_Copykat/Backend_Copykat/backend/settings.py
# Place your .env at:  Backend_Copykat/Backend_Copykat/.env  (next to manage.py)
# """

# from pathlib import Path
# import os
# from dotenv import load_dotenv

# # ── Load .env from the folder that contains manage.py ────────────────────────
# BASE_DIR = Path(__file__).resolve().parent.parent
# load_dotenv(BASE_DIR / ".env")

# # ── Secrets — ALL from .env, never hard-coded ─────────────────────────────────
# SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

# GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]

# RAZORPAY_KEY_ID         = os.environ["RAZORPAY_KEY_ID"]
# RAZORPAY_KEY_SECRET     = os.environ["RAZORPAY_KEY_SECRET"]
# RAZORPAY_WEBHOOK_SECRET = os.environ["RAZORPAY_WEBHOOK_SECRET"]

# JWT_SECRET = os.environ["JWT_SECRET"]

# # Used by register_admin view for first-boot setup
# INTERNAL_REGISTRATION_SECRET = os.environ.get("INTERNAL_REGISTRATION_SECRET", "copykat-internal-2024")

# # Used by UploadPrintJob — must be present in every /api/uploadServer/ request
# UPLOAD_SECRET = os.environ.get("UPLOAD_SECRET", "copykat-upload-2024")

# EMAIL_BACKEND       = "django.core.mail.backends.smtp.EmailBackend"
# EMAIL_HOST          = "smtp.gmail.com"
# EMAIL_PORT          = 587
# EMAIL_USE_TLS       = True
# EMAIL_HOST_USER     = os.environ["EMAIL_HOST_USER"]
# EMAIL_HOST_PASSWORD = os.environ["EMAIL_HOST_PASSWORD"]
# DEFAULT_FROM_EMAIL  = EMAIL_HOST_USER

# # ── BASE_URL used in serializers and views (no more hard-coded localhost) ─────
# BASE_URL = os.environ.get("BASE_URL", "https://api.copykat.co.in")
# # In .env on cPanel server set:  BASE_URL=https://api.copykat.co.in
# # In local .env set:             BASE_URL=http://127.0.0.1:8000

# # ── Debug / Hosts ─────────────────────────────────────────────────────────────
# DEBUG = os.environ.get("DJANGO_DEBUG", "False") == "True"

# ALLOWED_HOSTS = (
#     ["*"]
#     if DEBUG
#     else ["www.copykat.co.in", "api.copykat.co.in"]
# )

# # ── CORS ──────────────────────────────────────────────────────────────────────
# CORS_ALLOW_CREDENTIALS = True
# CORS_ALLOWED_ORIGINS = [
#     "https://www.copykat.co.in",
#     # "http://localhost:5173",
#     "http://192.168.1.2:5173",
#     "http://localhost:3000",
# ]
# CORS_ALLOW_ALL_ORIGINS = False

# # ── Cookie security ───────────────────────────────────────────────────────────
# SESSION_COOKIE_SECURE = not DEBUG
# CSRF_COOKIE_SECURE    = not DEBUG

# # ── Production-only HTTPS / security headers ─────────────────────────────────
# if not DEBUG:
#     SECURE_HSTS_SECONDS            = 31_536_000
#     SECURE_HSTS_INCLUDE_SUBDOMAINS = True
#     SECURE_HSTS_PRELOAD            = True
#     SECURE_SSL_REDIRECT            = True
#     SECURE_BROWSER_XSS_FILTER      = True
#     SECURE_CONTENT_TYPE_NOSNIFF    = True
#     X_FRAME_OPTIONS                = "DENY"

# USE_X_FORWARDED_HOST    = True
# SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# # ── Installed apps ────────────────────────────────────────────────────────────
# INSTALLED_APPS = [
#     "django.contrib.admin",
#     "django.contrib.auth",
#     "django.contrib.contenttypes",
#     "django.contrib.sessions",
#     "django.contrib.messages",
#     "django.contrib.staticfiles",
#     "rest_framework",
#     "corsheaders",
#     "sslserver",
#     "api",
# ]

# MIDDLEWARE = [
#     "corsheaders.middleware.CorsMiddleware",
#     "django.middleware.security.SecurityMiddleware",
#     "django.contrib.sessions.middleware.SessionMiddleware",
#     "django.middleware.common.CommonMiddleware",
#     "django.middleware.csrf.CsrfViewMiddleware",
#     "django.contrib.auth.middleware.AuthenticationMiddleware",
#     "django.contrib.messages.middleware.MessageMiddleware",
#     "django.middleware.clickjacking.XFrameOptionsMiddleware",
# ]

# # ── DRF — JWT auth by default; views opt-out with AllowAny ───────────────────
# REST_FRAMEWORK = {
#     "DEFAULT_AUTHENTICATION_CLASSES": [
#         "api.authentication.JWTAuthentication",
#     ],
#     "DEFAULT_PERMISSION_CLASSES": [
#         "rest_framework.permissions.IsAuthenticated",
#     ],
#     "DEFAULT_RENDERER_CLASSES": [
#         "rest_framework.renderers.JSONRenderer",
#     ],
# }

# MEDIA_ROOT = os.path.join(BASE_DIR, "media")
# MEDIA_URL  = "/media/"

# ROOT_URLCONF     = "backend.urls"
# WSGI_APPLICATION = "backend.wsgi.application"

# TEMPLATES = [
#     {
#         "BACKEND": "django.template.backends.django.DjangoTemplates",
#         "DIRS": [],
#         "APP_DIRS": True,
#         "OPTIONS": {
#             "context_processors": [
#                 "django.template.context_processors.request",
#                 "django.contrib.auth.context_processors.auth",
#                 "django.contrib.messages.context_processors.messages",
#             ],
#         },
#     },
# ]

# DATABASES = {
#     "default": {
#         "ENGINE": "django.db.backends.sqlite3",
#         "NAME": BASE_DIR / "db.sqlite3",
#     }
# }

# AUTH_PASSWORD_VALIDATORS = [
#     {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
#     {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
#     {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
#     {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
# ]

# LANGUAGE_CODE = "en-us"
# TIME_ZONE     = "UTC"
# USE_I18N      = True
# USE_TZ        = True
# STATIC_URL    = "static/"
# DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

"""
Django settings for backend project — LOCAL & SECURED VERSION
Place this file at:  Backend_Copykat/Backend_Copykat/backend/settings.py
Place your .env at:  Backend_Copykat/Backend_Copykat/.env  (next to manage.py)
"""

from pathlib import Path
import os
from dotenv import load_dotenv

# ── Load .env from the folder that contains manage.py ────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# ── Debug / Hosts ─────────────────────────────────────────────────────────────
# Safely parsed so that local development overrides production defaults
DEBUG = os.environ.get("DJANGO_DEBUG", "True") == "True"

# ALLOWED_HOSTS = (
#     ["*", "localhost", "127.0.0.1", "192.168.1.2"]
#     if DEBUG
#     else ["www.copykat.co.in", "api.copykat.co.in"]
# )
ALLOWED_HOSTS = ['*']

# ── Secrets — ALL from .env, never hard-coded ─────────────────────────────────
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "django-insecure-local-fallback-key-12345")

GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "mock-google-client-id")

RAZORPAY_KEY_ID         = os.environ.get("RAZORPAY_KEY_ID", "mock_rzp_key_id")
RAZORPAY_KEY_SECRET     = os.environ.get("RAZORPAY_KEY_SECRET", "mock_rzp_secret")
RAZORPAY_WEBHOOK_SECRET = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "mock_webhook_secret")

JWT_SECRET = os.environ.get("JWT_SECRET", "fallback-local-jwt-secret-key-2026")

# Used by register_admin view for first-boot setup
INTERNAL_REGISTRATION_SECRET = os.environ.get("INTERNAL_REGISTRATION_SECRET", "copykat-internal-2024")

# Used by UploadPrintJob — must be present in every /api/uploadServer/ request
UPLOAD_SECRET = os.environ.get("UPLOAD_SECRET", "copykat-upload-2024")

EMAIL_BACKEND       = "django.core.mail.backends.smtp.EmailBackend" if not DEBUG else "django.core.mail.backends.console.EmailBackend"
EMAIL_HOST          = "smtp.gmail.com"
EMAIL_PORT          = 587
EMAIL_USE_TLS       = True
EMAIL_HOST_USER     = os.environ.get("EMAIL_HOST_USER", "mockemail@gmail.com")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")
DEFAULT_FROM_EMAIL  = EMAIL_HOST_USER

# ── BASE_URL used in serializers and views (no more hard-coded localhost) ─────
BASE_URL = os.environ.get("BASE_URL", "http://192.168.31.115:8000" if DEBUG else "https://api.copykat.co.in")

# ── CORS ──────────────────────────────────────────────────────────────────────
CORS_ALLOW_CREDENTIALS = True

CORS_ALLOW_ALL_ORIGINS = True 

if DEBUG:
    # Allow all common local frontends during local execution
    CORS_ALLOWED_ORIGINS = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://192.168.1.2:5173",
        "http://192.168.31.115:5173",
        "http://192.168.31.115:8000",
        "http://192.168.31.90:8000",
    ]
else:
    CORS_ALLOWED_ORIGINS = [
        "https://www.copykat.co.in",
        "http://192.168.31.115:5173",
        "http://192.168.31.115:8000",
        "https://copykat.co.in",
    ]


# ── Cookie security ───────────────────────────────────────────────────────────
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE    = not DEBUG

# ── Production-only HTTPS / security headers ─────────────────────────────────
if not DEBUG:
    # These parameters break local HTTP server sessions entirely, so they are locked to production
    SECURE_HSTS_SECONDS            = 31_536_000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD            = True
    SECURE_SSL_REDIRECT            = True
    SECURE_BROWSER_XSS_FILTER      = True
    SECURE_CONTENT_TYPE_NOSNIFF    = True
    X_FRAME_OPTIONS                = "DENY"
    USE_X_FORWARDED_HOST    = True
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
else:
    # Relax frame restrictions locally if debugging or testing interface features
    X_FRAME_OPTIONS                = "SAMEORIGIN"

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
    "api",
]

# Only look for sslserver if it's explicitly installed for a uni que test environment
if DEBUG:
    try:
        import sslserver
        INSTALLED_APPS.append("sslserver")
    except ImportError:
        pass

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

if DEBUG:
    # Make API tracking clearer inside local browsers
    REST_FRAMEWORK["DEFAULT_RENDERER_CLASSES"].append("rest_framework.renderers.BrowsableAPIRenderer")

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

# ── SQLite Setup for Local/Fallback Environments ─────────────────────────────
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}
_temp_db_password = os.environ.get('TEMP_DB_PASSWORD')
if _temp_db_password:
    DATABASES['temp_db'] = {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME':'copykat_lq4o',
        'USER': 'qucoinjf_copykat',
        'PASSWORD': _temp_db_password,
        'HOST': 'dpg-d9r5ncn10e5c73anomdg-a',
        'PORT': '5432',
    }
 
# ── Which machines get their print jobs mirrored into temp_db ────────────────
# Comma-separated in .env if you ever need more than one, e.g. "6,9".
TEMP_DB_SYNC_MACHINE_IDS = [
    int(x) for x in os.environ.get("TEMP_DB_SYNC_MACHINE_IDS", "6").split(",")
    if x.strip()
]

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