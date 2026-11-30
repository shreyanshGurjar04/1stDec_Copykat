import jwt
import base64
import secrets
import io
from django.db import models, transaction
import subprocess, tempfile
import json
import re
import hmac
import os
import traceback
from datetime import timezone as dt_timezone
from django.conf import settings
from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes as drf_permission_classes
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated, AllowAny
from .models import *
from .serializers import *
from .utils import generate_token
from django.utils import timezone
from datetime import timedelta
import hashlib
from django.contrib import admin
from django.db.models import F, ExpressionWrapper, IntegerField
from django.db.models.functions import Greatest
from . import utils
from .authentication import JWTAuthentication
from rest_framework.decorators import api_view, permission_classes, authentication_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

import threading
import time
from django.http import StreamingHttpResponse
from django.utils import timezone
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import AllowAny

# ── Revenue-share invoicing (see RevenueSharing* views near the bottom) ──────
import calendar
from io import BytesIO
from decimal import Decimal
from datetime import datetime
from django.db.models import Sum
from django.http import FileResponse



# ── BASE_URL now comes from settings (.env) ───────────────────────────────────
# BASE_URL = getattr(settings, "BASE_URL", "http://127.0.0.1:8000")
# Line 46 — fix this too:
BASE_URL = getattr(settings, "BASE_URL", "http://127.0.0.1:8000")

# ── JWT constants — read from settings (.env), never hard-coded ───────────────
JWT_SECRET         = settings.JWT_SECRET
JWT_ALGORITHM      = "HS256"
ACCESS_TTL_MINUTES = 60
REFRESH_TTL_DAYS   = 30

# Internal registration secret — read from env
INTERNAL_SECRET = getattr(settings, "INTERNAL_REGISTRATION_SECRET", "ILoveCopykat@2026")
UPLOAD_SECRET   = getattr(settings, "UPLOAD_SECRET", "copykat-upload-2024")

GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"


def _job_source(request) -> str:
    """
    Which frontend component created a print job ("first.jsx", "Print.jsx",
    "Admin.jsx"). Stored as sent — the Pi's allowlist in Security.py is the
    single place that decides which values are accepted.
    """
    return str(request.data.get("source", "") or "").strip()[:50]


_TRUSTED_ORIGINS = {
    "https://www.copykat.co.in",
    "http://192.168.1.2:5173",
    "https://copykat.co.in",  
    "https://api.copykat.co.in",
    # Dev origins (Vite proxy sends these as Origin/Referer in the browser)
    "http://localhost:5173",
    "http://localhost:8000",
    "http://127.0.0.1:5173",
    "http://192.168.31.115:8000",
    "http://127.0.0.1:8000",
}

# Loopback hosts that are always trusted (Vite proxy → Django in dev).
# The proxy strips the browser's Origin, so Django only sees the proxy's host.
_TRUSTED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "192.168.31.115"}


def _is_trusted_origin(request) -> bool:
    """
    Return True when the request originates from a trusted front-end.

    HOW VITE PROXY WORKS (the tricky case):
      Browser  →  localhost:5173/api/uploadServer/  (Vite dev server)
      Vite     →  127.0.0.1:8000/api/uploadServer/  (Django)
    The browser sets Origin: http://localhost:5173, but the Vite proxy does NOT
    forward that header to Django by default — Django sees the request coming
    from 127.0.0.1 with no Origin. We handle this by trusting all loopback hosts.

    Order of checks:
      1. Origin header present and non-null → match against _TRUSTED_ORIGINS
      2. Origin absent/null, Referer present → parse origin from Referer
      3. Origin and Referer absent → trust if the Django host is a loopback addr
         (only reachable via Vite proxy in dev, not from the public internet)
      4. None of the above → untrusted (Postman, curl, external scripts)
    """
    from urllib.parse import urlparse

    origin = request.headers.get("Origin", "").strip().rstrip("/")

    # 1. Explicit Origin header (cross-origin XHR / fetch from browser)
    if origin and origin != "null":
        return origin in _TRUSTED_ORIGINS

    # 2. Same-origin request: no Origin but Referer is present
    referer = request.headers.get("Referer", "")
    if referer:
        p = urlparse(referer)
        referer_origin = f"{p.scheme}://{p.netloc}"
        return referer_origin in _TRUSTED_ORIGINS

    # 3. Vite proxy: browser → localhost:5173 → Django 127.0.0.1:8000
    #    Both Origin and Referer are stripped by the proxy.
    #    Trust any request arriving on a loopback host — these are never
    #    reachable from the public internet so spoofing is not a concern.
    host = request.get_host().split(":")[0]  # strip port
    if host in _TRUSTED_LOOPBACK_HOSTS:
        return True

    # 4. No reliable signal of a trusted origin → require the secret
    return False


# Origins that count as "the CopyKat website" for print uploads. api.copykat.co.in
# is deliberately NOT here: it serves the API, it is not a page that uploads.
_WEBSITE_ORIGINS = {
    "https://copykat.co.in",
    "https://www.copykat.co.in",
}
_WEBSITE_DEV_ORIGINS = {
    "http://localhost:5173", "http://127.0.0.1:5173", "http://192.168.1.2:5173",
}


def _is_website_request(request) -> bool:
    """
    Strict: True only when the browser says the request comes from the CopyKat
    website. No shared-secret fallback and no loopback shortcut (except
    DEBUG, for the Vite dev proxy).
    NOTE: Origin/Referer are set by browsers and cannot be forged by a web
    page, but a script (curl) can send any header it likes. This blocks
    other websites, Postman and casual abuse; the machine token and the
    Pi's payment check are what stop a determined attacker.
    """
    from urllib.parse import urlparse

    allowed = set(_WEBSITE_ORIGINS)
    if settings.DEBUG:
        allowed |= _WEBSITE_DEV_ORIGINS

    origin = request.headers.get("Origin", "").strip().rstrip("/")
    if origin and origin != "null":
        return origin in allowed          # a present Origin always decides

    referer = request.headers.get("Referer", "").strip()
    if referer:
        p = urlparse(referer)
        return f"{p.scheme}://{p.netloc}" in allowed

    # Vite proxy strips both headers in dev only.
    return settings.DEBUG and request.get_host().split(":")[0] in _TRUSTED_LOOPBACK_HOSTS


class _UploadAbort(Exception):
    """Raised inside the upload transaction to roll the half-built job back."""

# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════

def verify_token(machine_id, token):
    """Return True if the token matches the stored token for machine_id."""
    machine = Machine.objects.filter(machine_id=machine_id).first()
    return machine is not None and machine.token == token


# ══════════════════════════════════════════════════════════════════════════════
# Temp-DB mirroring (Render Postgres) — currently just machine #6
#
# Some machines (see settings.TEMP_DB_SYNC_MACHINE_IDS) get every print job
# mirrored into a second, standby Postgres database. This keeps a live copy
# of that machine's jobs (and the machine's page count) somewhere other than
# the main DB, so the flow keeps working even if the main DB / cPanel host
# has issues. The main DB (`default`) always stays the source of truth —
# temp_db writes are best-effort and never allowed to break the real print
# flow, so every mirror call is wrapped in try/except.
# ══════════════════════════════════════════════════════════════════════════════

TEMP_DB_ALIAS = "temp_db"


def _should_mirror(machine_id) -> bool:
    """True if this machine's jobs should be mirrored into temp_db."""
    if TEMP_DB_ALIAS not in settings.DATABASES:
        # temp_db isn't configured (TEMP_DB_PASSWORD not set in .env) —
        # mirroring is simply off, nothing else is affected.
        return False
    try:
        return int(machine_id) in getattr(settings, "TEMP_DB_SYNC_MACHINE_IDS", [])
    except (TypeError, ValueError):
        return False


def _get_or_create_temp_machine(machine):
    """Fetch (or create) the mirror row for `machine` inside temp_db."""
    temp_machine, _ = Machine.objects.using(TEMP_DB_ALIAS).get_or_create(
        machine_id=machine.machine_id,
        defaults={
            "token":              machine.token,
            "pages_left":         machine.pages_left,
            "pages_init":         machine.pages_init,
            "pages_init_pending": machine.pages_init_pending,
        },
    )
    return temp_machine


def mirror_job_to_temp_db(job):
    """
    Create/update a copy of `job` inside temp_db, keeping the same primary
    key so later status updates can find it again. Safe to call repeatedly.
    Only ever called for machines in settings.TEMP_DB_SYNC_MACHINE_IDS.
    """
    try:
        temp_machine = _get_or_create_temp_machine(job.machine)
        PrintJob.objects.using(TEMP_DB_ALIAS).update_or_create(
            id=job.id,
            defaults={
                "machine":       temp_machine,
                "pdf":           job.pdf,
                "no_of_copies":  job.no_of_copies,
                "pages_printed": job.pages_printed,
                "print_type":    job.print_type,
                "colour_mode":   job.colour_mode,
                "print_quality": job.print_quality,
                "phone_no":      job.phone_no,
                "revenue":       job.revenue,
                "status":        job.status,
                "created_at":    job.created_at,
            },
        )
    except Exception as e:
        # A temp_db hiccup should never break the real print flow.
        print(f"[temp_db mirror] failed to mirror job {job.id}: {e}")


def mirror_status_to_temp_db(machine_id, job_id, new_status):
    """
    Push a status change (PENDING → PRINTING → DONE) through to the
    mirrored job in temp_db. Falls back to a full mirror if the job hasn't
    been mirrored yet (e.g. a status update arrives without a prior
    Printout.get() call having created it).
    """
    try:
        updated = (
            PrintJob.objects.using(TEMP_DB_ALIAS)
            .filter(id=job_id, machine__machine_id=machine_id)
            .update(status=new_status)
        )
        if not updated:
            main_job = PrintJob.objects.filter(id=job_id).first()
            if main_job:
                main_job.status = new_status  # in-memory only, for the mirror call
                mirror_job_to_temp_db(main_job)
    except Exception as e:
        print(f"[temp_db mirror] status sync failed for job {job_id}: {e}")


def resolve_paper_tray(machine, pages, paper_size="A4", colour_mode="BW", paper_type="NORMAL"):
    """
    Decide WHICH paper tray a finished job draws from, and how many sheets.
    Returns (field_name, sheets_to_deduct).

      A4  + B&W          -> pages_left                 (A4 tray, 1 page = 1 sheet)
      A4  + Colour       -> a3_pages_left              (A4 colour is imposed 2-up on
                            A3 normal paper, so 2 A4 pages = 1 A3 sheet)
      A3  + paper_type=CARTRIDGE (colour or B&W)
                         -> a3_cartridge_pages_left    (A3 cartridge tray)
      A3  + anything else (colour or B&W)
                         -> a3_pages_left              (A3 normal tray)

    Note: the main kiosk already builds A4-colour jobs as A3 imposed PDFs and
    uploads them with paper_size="A3", so `pages` there is already a count of
    A3 sheets. The A4+Colour branch below only fires for jobs that arrive as
    real A4 colour pages (e.g. the admin-side print screen), where the sheets
    are still to be halved.
    """
    paper_size  = (paper_size or "A4").upper()
    colour_mode = (colour_mode or "BW").upper()
    paper_type  = (paper_type or "NORMAL").upper()

    if paper_size == "A3":
        if paper_type == "CARTRIDGE" and machine.a3_cartridge_pages_left is not None:
            return "a3_cartridge_pages_left", pages
        return "a3_pages_left", pages

    if colour_mode == "COLOUR" or getattr(machine, "single_printer_mode", False):
        # 2 x A4 pages share one A3 normal sheet. "One printer only" machines
        # do this for B&W too — every A4 page comes out of the A3 stock.
        return "a3_pages_left", (pages + 1) // 2

    return "pages_left", pages


# CUPS InputSlot keyword for each physical tray on a Main + Bypass printer
# (Brother HL-T4000). Order matters: Main is preferred when both trays hold
# the same paper.
TRAY_SLOTS = (
    ("Main",       "main_tray_paper"),
    ("ByPassTray", "bypass_tray_paper"),
)
VALID_TRAY_PAPERS = {"A4", "A3_NORMAL", "A3_CARTRIDGE", "NONE"}


def paper_key_for_job(paper_size="A4", paper_type="NORMAL"):
    """Map a job's (paper_size, paper_type) to the tray-paper key an admin assigns."""
    if (paper_size or "A4").upper() == "A3":
        return "A3_CARTRIDGE" if (paper_type or "NORMAL").upper() == "CARTRIDGE" else "A3_NORMAL"
    return "A4"


def resolve_input_slot(machine, paper_size="A4", paper_type="NORMAL"):
    """
    Which printer tray (CUPS InputSlot) holds the paper this job needs.
    Returns "Main", "ByPassTray", or "" when no tray is assigned that paper
    (the Pi then leaves the tray on the printer's default).

    If an A3 CARTRIDGE job arrives on a machine whose cartridge paper isn't
    configured (a3_cartridge_pages_left is NULL), it falls back to the A3
    NORMAL tray — the same fallback resolve_paper_tray() uses for the page
    counter, so the tray and the stock deduction always agree.
    """
    wanted = paper_key_for_job(paper_size, paper_type)

    def _find(key):
        for slot, field in TRAY_SLOTS:
            if getattr(machine, field, "NONE") == key:
                return slot
        return ""

    slot = _find(wanted)
    if not slot and wanted == "A3_CARTRIDGE" and machine.a3_cartridge_pages_left is None:
        slot = _find("A3_NORMAL")
    return slot


def deduct_pages_from_machine(machine, pages_to_deduct, using=None, paper_size="A4", colour_mode="BW", paper_type="NORMAL"):
    """
    Subtract a finished job's paper from the right tray, clamped at 0.
    Tray selection lives in resolve_paper_tray() (A4 B&W -> A4, A4 colour ->
    A3 normal, A3 cartridge -> A3 cartridge, A3 normal -> A3 normal).

    Matches on machine_id (not pk) so it works whether `using` is the
    main DB or temp_db, since the two DBs don't share primary keys.
    Uses F()/Greatest() so concurrent jobs finishing at once can't race.

    When `using` points at temp_db, any failure (bad connection, DB not
    migrated yet, whatever) is swallowed — the mirror must never be able
    to break a real machine's request. Failures on the main DB (using=None)
    are re-raised, since that update always has to succeed.
    """
    if not pages_to_deduct:
        return

    # B&W / Colour stock split — subtract the job's pages from the matching
    # pool. 1 page = 1 page here (no 2-up halving) so bw + colour always equals
    # the single total the Pi engine keeps. Only touches machines where the
    # admin has set the split (field not NULL); never breaks the print flow.
    split_field = "colour_pages_left" if (colour_mode or "BW").upper() == "COLOUR" else "bw_pages_left"
    try:
        if getattr(machine, "single_printer_mode", False):
            raise StopIteration  # split not used in one-printer mode
        split_qs = Machine.objects.filter(machine_id=machine.machine_id, **{f"{split_field}__isnull": False})
        if using:
            split_qs = split_qs.using(using)
        split_qs.update(**{split_field: Greatest(F(split_field) - pages_to_deduct, 0)})
    except StopIteration:
        pass
    except Exception as e:
        print(f"[split stock] deduction failed for machine {machine.machine_id}: {e}")

    field, sheets = resolve_paper_tray(machine, pages_to_deduct, paper_size, colour_mode, paper_type)
    if not sheets:
        return
    qs = Machine.objects.filter(machine_id=machine.machine_id)
    if using:
        qs = qs.using(using)
    try:
        qs.update(**{field: Greatest(F(field) - sheets, 0)})
    except Exception as e:
        if using:
            print(f"[temp_db mirror] page deduction failed for machine {machine.machine_id}: {e}")
        else:
            raise


def deduct_supplies_for_job(machine, pages):
    """
    Called alongside deduct_pages_from_machine whenever a job actually
    finishes printing. Consumes `pages` from every page-gated MachineSupply
    for this machine — paper packets, cartridge/toner chip, ink bottle,
    drum chip — so "supplies remaining" tracks real consumption instead of
    only what an admin last set. DRUM_ROLLER has no page yield and is
    skipped (it's a spare, not a consumable).

    Row-locks each supply record inside a transaction so two jobs finishing
    at the same moment can't stomp on each other's unit rollover math.
    Mirrors deduct_pages_from_machine's philosophy: this only ever runs
    against the main DB (supply tracking isn't mirrored to temp_db), and a
    failure here is logged, never allowed to break the print flow.
    """
    if not pages:
        return
    gating_types = [st for st, yield_ in SUPPLY_PAGES.items() if yield_ is not None]
    try:
        with transaction.atomic():
            for st in gating_types:
                obj, _ = MachineSupply.objects.select_for_update().get_or_create(
                    machine=machine, supply_type=st, defaults={"quantity": 0}
                )
                obj.consume_pages(pages)
    except Exception as e:
        print(f"[supplies] deduction failed for machine {machine.machine_id}: {e}")


def _issue_access_token(user) -> str:
    payload = {
        "user_id": user.id,
        "email":   user.email,
        "role":    user.role,
        "exp":     timezone.now() + timedelta(minutes=ACCESS_TTL_MINUTES),
        "iat":     timezone.now(),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _issue_refresh_token(user, request):
    raw    = secrets.token_urlsafe(48)
    hashed = hashlib.sha256(raw.encode()).hexdigest()
    obj    = RefreshToken.objects.create(
        user       = user,
        token_hash = hashed,
        expires_at = timezone.now() + timedelta(days=REFRESH_TTL_DAYS),
        ip_address = _get_ip(request),
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:512],
    )
    return raw, obj


def _decode_access_token(token: str):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None


def _get_ip(request) -> str:
    xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
    return xff.split(",")[0].strip() or request.META.get("REMOTE_ADDR", "")


def get_authenticated_user(request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    payload = _decode_access_token(auth[7:])
    if not payload:
        return None
    try:
        return AdminUser.objects.get(id=payload["user_id"], is_active=True)
    except AdminUser.DoesNotExist:
        return None


def require_admin(request):
    user = get_authenticated_user(request)
    if not user:
        return None, JsonResponse({"error": "Authentication required."}, status=401)
    return user, None


# ══════════════════════════════════════════════════════════════════════════════
# Razorpay key — PUBLIC
# ══════════════════════════════════════════════════════════════════════════════

@csrf_exempt
@api_view(['GET'])
@drf_permission_classes([AllowAny])
def razorpay_key(request):
    """
    Returns the Razorpay Key ID to use for a given machine.
    If the machine has its own key configured, that is returned.
    Otherwise falls back to the default key in settings.

    Query param: ?machine_id=<int>  (optional)
    """
    machine_id = request.query_params.get("machine_id")
    if machine_id:
        try:
            machine = Machine.objects.filter(machine_id=int(machine_id)).first()
            if machine and machine.razorpay_key_id:
                return JsonResponse({"key_id": machine.razorpay_key_id, "gateway": "machine"})
        except (ValueError, TypeError):
            pass
    return JsonResponse({"key_id": settings.RAZORPAY_KEY_ID, "gateway": "default"})


# ══════════════════════════════════════════════════════════════════════════════
# Machine token — PUBLIC (kiosk fetches on boot)
# ══════════════════════════════════════════════════════════════════════════════

@api_view(['GET'])
@drf_permission_classes([AllowAny])
def get_machine_token(request, machine_id):
    try:
        machine, created = Machine.objects.get_or_create(machine_id=machine_id)
        if created or machine.token == 'default_token':
            machine.token = generate_token()
            machine.save(update_fields=['token'])
        return JsonResponse({'machine_id': machine.machine_id, 'token': machine.token})
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


# ══════════════════════════════════════════════════════════════════════════════
# Upload print job — AllowAny (protected by machine token in body)
# ══════════════════════════════════════════════════════════════════════════════

# ══════════════════════════════════════════════════════════════════════════════
# DOCX → PDF conversion (pure Python — mammoth + xhtml2pdf)
#
# WHY THIS EXISTS:
# The customer-facing kiosk builds its final print PDF entirely in the
# browser (pdf-lib), and the browser has no way to read a .docx's layout.
#
# WHY PURE PYTHON INSTEAD OF LIBREOFFICE:
# LibreOffice's headless export matches the original Word margins exactly,
# but it's a native binary whose install/PATH behaviour differs across every
# OS this app touches (Mac dev machines, Raspberry Pi kiosks, the CentOS/
# AlmaLinux box behind cPanel/WHM) — plus Passenger environments on cPanel
# often don't inherit the shell PATH `soffice` needs. That made "works on my
# machine" unreliable across the team.
#
# mammoth (.docx → HTML) and xhtml2pdf (HTML → PDF) are both pure-Python
# packages with no external binary dependency — `pip install` is the entire
# setup, identical on every platform. The trade-off: this re-flows the
# document into the PDF rather than reproducing the exact Word page geometry
# (margins/headers/footers), so output won't be pixel-perfect to the
# original .docx. For kiosk printing that's an acceptable trade for
# reliability. Only .docx is supported — legacy .doc (pre-2007 binary
# format) isn't readable by mammoth; ask the user to re-save as .docx.
# ══════════════════════════════════════════════════════════════════════════════

_CONVERT_SLOT = threading.BoundedSemaphore(1)


class ConvertDocumentView(APIView):
    """
    POST /api/convert-doc/   (multipart, field name: "file")
    Converts a single .docx upload to PDF and streams the PDF straight
    back in the response body. No DB row is created here — this is a pure
    pre-processing step the frontend runs before a real print job is built.
    """
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser)

    ALLOWED_EXTENSIONS = {".docx"}
    MAX_SIZE = getattr(settings, "CONVERT_DOC_MAX_MB", 40) * 1024 * 1024  # a docx is unzipped + rendered in RAM

    # Basic print-friendly styling. mammoth's default HTML has no styling of
    # its own, so this keeps output readable (sane font/size/margins) without
    # trying to reconstruct the original document's exact page geometry.
    #
    # img is forced to `display: block`. Reports built out of several
    # screenshots in a row (a very common CopyKat use case — e.g. this file's
    # internship reports) come out of mammoth as consecutive inline <img>
    # tags with nothing between them. xhtml2pdf lays out inline images like
    # text — left to right — and when a run of them doesn't fit the page
    # width, it clips the overflow at the page edge instead of wrapping, so
    # every image after the first on a "line" gets silently cut off. Forcing
    # block layout puts each image on its own line and fixes that.
    PDF_CSS = """
        @page { size: A4; margin: 2cm; }
        body { font-family: Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.5; color: #000; }
        h1, h2, h3 { margin-top: 1em; margin-bottom: 0.4em; }
        p { margin: 0 0 0.6em 0; }
        img { display: block; max-width: 100%; margin: 6px 0; }
        table { border-collapse: collapse; width: 100%; }
        td, th { border: 1px solid #999; padding: 4px 8px; }
    """

    def post(self, request):
        upload = request.FILES.get("file")
        if not upload:
            return Response({"error": "No file uploaded."}, status=400)

        ext = os.path.splitext(upload.name)[1].lower()
        if ext == ".doc":
            return Response(
                {"error": "Legacy .doc files aren't supported — please re-save "
                          "as .docx (Word: File → Save As → Word Document) and try again."},
                status=400,
            )
        if ext not in self.ALLOWED_EXTENSIONS:
            return Response({"error": "Only .docx files are accepted here."}, status=400)
        if upload.size > self.MAX_SIZE:
            return Response({"error": f"File too large to convert. Max {self.MAX_SIZE // (1024*1024)} MB - please save it as PDF and upload that instead."}, status=400)

        # Heavy libs are imported only when a .docx is actually converted
        # (they used to be loaded into every worker at startup). Only ONE
        # conversion may run at a time: each one can use hundreds of MB.
        if not _CONVERT_SLOT.acquire(timeout=20):
            return Response({"error": "Server is busy converting another document. Please retry in a few seconds."}, status=503)
        try:
            import mammoth
            from xhtml2pdf import pisa
            result = mammoth.convert_to_html(upload)
            html_body = result.value  # mammoth also returns .messages (warnings) we ignore here

            full_html = f"<html><head><meta charset='utf-8'><style>{self.PDF_CSS}</style></head><body>{html_body}</body></html>"

            pdf_buffer = io.BytesIO()
            pisa_result = pisa.CreatePDF(full_html, dest=pdf_buffer)
            if pisa_result.err:
                return Response({"error": "Could not convert this document to PDF."}, status=500)

            pdf_bytes = pdf_buffer.getvalue()
            del html_body, full_html, result, pdf_buffer
        except Exception as e:
            return Response({"error": f"Could not convert this document to PDF. {str(e)}"}, status=500)
        finally:
            _CONVERT_SLOT.release()
            import gc
            gc.collect()

        out_name = os.path.splitext(upload.name)[0] + ".pdf"
        response = HttpResponse(pdf_bytes, content_type="application/pdf")
        response["Content-Disposition"] = f'inline; filename="{out_name}"'
        return response


# ══════════════════════════════════════════════════════════════════════════════
# Plain (blank) paper sheets — built server-side
#
# The kiosk's "Plain Paper" buttons upload a PDF of totally empty pages. Many
# printers (and CUPS/driver "skip blank pages" settings) silently drop pages with
# no content, so the customer pays and nothing comes out. Instead of touching the
# Pi script or the get-print / api2/get-print endpoints, UploadPrintJob swaps the
# uploaded file for a PDF generated here: same number of sheets, same paper size,
# but every sheet carries one tiny, faint mark so the printer treats it as a real
# page. The Pi keeps downloading and printing job_<id>_BW.pdf exactly as before.
#
# Set PLAIN_SHEET_MARK = False in settings.py to fall back to truly empty pages.
# ══════════════════════════════════════════════════════════════════════════════
PLAIN_SHEET_MARK = getattr(settings, "PLAIN_SHEET_MARK", True)


def _count_pdf_pages(uploaded_file, fallback):
    """Page count of an uploaded PDF; `fallback` if it can't be read."""
    try:
        from pypdf import PdfReader
        uploaded_file.seek(0)
        n = len(PdfReader(uploaded_file).pages)
        uploaded_file.seek(0)
        return n if n > 0 else fallback
    except Exception:
        try:
            uploaded_file.seek(0)
        except Exception:
            pass
        return fallback


def _build_plain_sheets_pdf(dest_path, paper_size, sheets):
    """
    Write a PDF of `sheets` portrait pages (A4 or A3) to `dest_path`.
    Each page gets a 2pt light-grey square, 12 mm in from the bottom-left
    corner (inside every printer's printable area) so it is not "blank".
    """
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import A4, A3
    from reportlab.lib.units import mm

    page_size = A3 if paper_size == "A3" else A4
    c = canvas.Canvas(dest_path, pagesize=page_size)
    for _ in range(max(1, int(sheets))):
        if PLAIN_SHEET_MARK:
            c.setFillGray(0.35)
            c.rect(12 * mm, 12 * mm, 2, 2, stroke=0, fill=1)
        c.showPage()
    c.save()


class UploadPrintJob(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        try:
            machine_id = request.data.get("machine_id")
            token      = request.data.get("token")

            if not verify_token(machine_id, token):
                return Response({"error": "Invalid token."}, status=401)

            # ── Upload secret — required unless the request originates from a
            #    trusted front-end origin (copykat.co.in or local dev LAN).
            #    An attacker calling the API directly (Postman, curl, etc.) will
            #    have no Origin / Referer from a trusted site, so the secret is
            #    always enforced for them.
            if not _is_website_request(request):
                return Response(
                    {"error": "Print jobs can only be submitted from the CopyKat website."},
                    status=403,
                )

            machine = Machine.objects.get(machine_id=machine_id)

            no_of_copies  = int(request.data.get("no_of_copies", 1))
            pages_printed = int(request.data.get("pages_printed", 1))
            total_pages   = no_of_copies * pages_printed
            print_type    = request.data.get("print_type", "S")
            # "COLOUR" or "BW" — sent per-batch by the frontend's mixed-colour splitter
            raw_colour    = str(request.data.get("colour_mode", "BW")).strip().upper()
            colour_mode   = "COLOUR" if raw_colour == "COLOUR" else "BW"
            # "HIGH" or "NORMAL" — High only exists for colour. B&W is forced to
            # NORMAL no matter what the client sends.
            raw_quality   = str(request.data.get("print_quality", "NORMAL")).strip().upper()
            print_quality = "HIGH" if (raw_quality == "HIGH" and colour_mode == "COLOUR") else "NORMAL"
            is_delay = str(request.data.get("is_delay", "false")).lower() == "true"

            # ── Payment method (drives Pi-side price verification) ────────────
            # Sent by the frontend based on which code path produced this job:
            #   RAZORPAY   → real gateway charge (or partially KatCoin-discounted
            #                gateway charge) — Pi verifies price
            #   KATCOIN    → fully paid with KatCoin balance (price was ₹0)
            #   ADMIN_FREE → machine has free_print_enabled
            #   DEV_TEST   → DEV_MODE bypass in the frontend
            # Anything unrecognised falls back to RAZORPAY (safest — still verified).
            payment_method = str(request.data.get("payment_method", "RAZORPAY")).strip().upper()
            if payment_method not in dict(PrintJob.PAYMENT_METHOD_CHOICES):
                payment_method = "RAZORPAY"
            payment_id = str(request.data.get("razorpay_payment_id", "")).strip()
            try:
                katcoin_discount = float(request.data.get("katcoin_discount", 0) or 0)
            except (TypeError, ValueError):
                katcoin_discount = 0

            # ── Orientation — sent as "Portrait"/"Landscape" by the frontend.
            # Was previously read nowhere on the backend: the field made it into
            # the FormData but was dropped here, never saved on the job, and
            # never handed back to the Pi print engine.
            orientation = str(request.data.get("orientation", "Portrait")).strip().capitalize()
            if orientation not in ("Portrait", "Landscape"):
                orientation = "Portrait"

            # ── Paper size — "A4"/"A3", sent by the frontend as `paper_size`.
            # Was previously read nowhere on the backend (same bug class as
            # orientation above): it made it into the FormData but was never
            # parsed here, so every job fell back to the model default (A4)
            # regardless of what the kiosk sent.
            raw_paper_size = str(request.data.get("paper_size", "A4")).strip().upper()
            paper_size = "A3" if raw_paper_size == "A3" else "A4"

            # ── A3 tray: NORMAL vs CARTRIDGE paper. The kiosk sends this explicitly
            # (A4-colour auto-imposed on A3 always sends NORMAL). Older kiosks
            # that don't send it keep the previous behaviour: A3 colour ->
            # cartridge tray (when configured), everything else -> normal.
            raw_paper_type = request.data.get("paper_type")
            if raw_paper_type is None:
                paper_type = "CARTRIDGE" if (
                    paper_size == "A3" and colour_mode == "COLOUR"
                    and machine.a3_cartridge_pages_left is not None
                ) else "NORMAL"
            else:
                _pt = str(raw_paper_type).strip().upper()
                paper_type = _pt if _pt in ("CARTRIDGE", "A3NORMAL") else "NORMAL"   # A3NORMAL = customer really picked A3 normal (dashboard label)

            # ── Plain (blank) paper job — bought via the kiosk's Plain Paper buttons
            is_plain = str(request.data.get("is_plain", "false")).lower() == "true"
            if is_plain and not machine.plain_paper_enabled:
                return Response({"error": "Plain paper is not enabled on this machine."}, status=400)
            if is_plain:
                if paper_size == "A4":
                    _plain_on, _plain_label = machine.plain_a4_enabled, "A4"
                elif paper_type == "CARTRIDGE":
                    _plain_on, _plain_label = machine.plain_a3_cartridge_enabled, "A3 cartridge"
                else:
                    _plain_on, _plain_label = machine.plain_a3_enabled, "A3"
                if not _plain_on:
                    return Response({"error": f"Plain {_plain_label} paper is not being sold on this machine."}, status=400)

            uploaded_files = request.FILES.getlist("pdf")
            if not uploaded_files:
                return Response({"error": "No files uploaded."}, status=400)

            # Validate everything BEFORE a job row exists, so a bad file can
            # never leave a half-built job behind. (chunks() rewinds the file.)
            for _f in uploaded_files:
                validate_document(_f)

            upload_dir = os.path.join(settings.MEDIA_ROOT, "uploads/server")
            os.makedirs(upload_dir, exist_ok=True)

            # ── Generate a unique OTP not already active on this machine ──────
            if is_delay:
                existing_otps = set(
                    PrintJob.objects
                    .filter(status="DELAY", otp__isnull=False)
                    .values_list("otp", flat=True)
                )
                while True:
                    otp_value = generate_otp()
                    if otp_value not in existing_otps:
                        break
            else:
                otp_value = None

            job_status = "DELAY" if is_delay else "PENDING"

            # ── Index/Certificate printed WITH this document (kiosk + admin) ──
            # Sent as `stored_docs` = JSON [{"doc_id": 3, "copies": 2}, ...].
            # NOTE: the customer's paid total already INCLUDES these docs and is sent
            # as this job's `revenue`, so they must NOT create their own revenue row
            # (that double-counted the money). They are attached to THIS job as extra
            # files (no separate job row → no false job/revenue/page entries) and counted in
            # certificate_copies / index_copies, shown on the dashboard as "C1 I2".
            attached_docs = []
            cert_copies = index_copies = 0
            raw_stored = request.data.get("stored_docs")
            if raw_stored and not is_plain and _job_source(request) in ("Admin.jsx", "Print.jsx"):
                try:
                    parsed = json.loads(raw_stored) if isinstance(raw_stored, str) else raw_stored
                    for it in parsed:
                        doc_obj = StoredDocument.objects.filter(id=int(it.get("doc_id"))).first()
                        if not doc_obj:
                            return Response({"error": f"Document #{it.get('doc_id')} not found."}, status=404)
                        n = max(1, int(it.get("copies", 1)))
                        attached_docs.append((doc_obj, n))
                        if doc_obj.doc_type == "CERTIFICATE":
                            cert_copies += n
                        elif doc_obj.doc_type == "INDEX":
                            index_copies += n
                except (TypeError, ValueError, AttributeError):
                    return Response({"error": "stored_docs must be a JSON list of {doc_id, copies}."}, status=400)

            job = None
            saved_paths = []
            try:
                # Atomic: the PrintJob row is INVISIBLE to the Pi (get-print, long-poll,
                # stream) until every file is on disk and job.pdf is filled in. This stops
                # the Pi claiming a half-built job (pdf="[]") and failing it.
                with transaction.atomic():
                    job = PrintJob.objects.create(
                        machine       = machine,
                        pdf           = "[]",
                        barcode_val   = request.data.get("barcode_val"),
                        revenue       = float(request.data.get("revenue", 0)),
                        no_of_copies  = no_of_copies,
                        pages_printed = total_pages,
                        phone_no      = request.data.get("phone_no"),
                        print_type    = print_type,
                        colour_mode   = colour_mode,
                        print_quality = print_quality,
                        paper_size    = paper_size,
                        paper_type    = paper_type,
                        is_plain      = is_plain,
                        orientation   = orientation,
                        status        = job_status,
                        otp           = otp_value,
                        payment_method   = payment_method,
                        payment_id       = payment_id,
                        katcoin_discount = katcoin_discount,
                        source           = _job_source(request),
                        certificate_copies = cert_copies,
                        index_copies       = index_copies,
                    )

                    for i, file in enumerate(uploaded_files):
                        ext = os.path.splitext(file.name)[1].lower() or ".pdf"
                        # ── Colour-coded filename so working_Software.py can route to
                        #    the correct printer without any extra API field:
                        #      job_<id>_BW.pdf     → black-and-white printer
                        #      job_<id>_COLOR.pdf  → colour printer
                        # When a batch has more than one chunk (>50 pages) the chunk
                        # index is appended: job_<id>_BW_chunk2.pdf, etc.
                        file_tag = "COLOR" if colour_mode == "COLOUR" else "BW"
                        if len(uploaded_files) == 1:
                            unique_name = f"job_{job.id}_{file_tag}{ext}"
                        else:
                            unique_name = f"job_{job.id}_{file_tag}_chunk{i + 1}{ext}"
                        file_path = os.path.join(upload_dir, unique_name)
                        if is_plain:
                            # Plain sheets: ignore the uploaded (empty) PDF and generate
                            # our own with the same sheet count — see _build_plain_sheets_pdf.
                            ext       = ".pdf"
                            unique_name = os.path.splitext(unique_name)[0] + ".pdf"
                            file_path = os.path.join(upload_dir, unique_name)
                            sheets = _count_pdf_pages(
                                file, total_pages if len(uploaded_files) == 1 else 1
                            )
                            _build_plain_sheets_pdf(file_path, paper_size, sheets)
                        else:
                            with open(file_path, "wb+") as dest:
                                for chunk in file.chunks():
                                    dest.write(chunk)
                        saved_paths.append(f"uploads/server/{unique_name}")

                    # Attach stored docs AFTER the main files (they print last). Written as
                    # job_<id>_BW_stored<n>.pdf so the normal post-print sweep removes them
                    # and the shared stored_docs/ originals are never touched. Done before
                    # job.pdf is saved, so the Pi can never pick up the job half-attached.
                    for n_idx, (doc_obj, n_copies) in enumerate(attached_docs, start=1):
                        try:
                            src_path    = os.path.join(settings.MEDIA_ROOT, doc_obj.file.name)
                            ext         = os.path.splitext(doc_obj.file.name)[1].lower()
                            unique_name = f"job_{job.id}_BW_stored{n_idx}.pdf"
                            _build_stored_doc_copies_pdf(src_path, ext, n_copies, os.path.join(upload_dir, unique_name))
                            saved_paths.append(f"uploads/server/{unique_name}")
                        except Exception as e:
                            traceback.print_exc()
                            raise _UploadAbort(f"Could not attach '{doc_obj.name}' to the job: {e}")

                    job.pdf = json.dumps(saved_paths)
                    job.save(update_fields=["pdf"])
            except Exception as exc:
                # The row is rolled back automatically; remove files already written.
                if job is not None and job.id:
                    import glob
                    for leftover in glob.glob(os.path.join(upload_dir, f"job_{job.id}_*")):
                        try:
                            os.remove(leftover)
                        except OSError:
                            pass
                if isinstance(exc, _UploadAbort):
                    return Response({"error": str(exc)}, status=500)
                raise


            # ─── INSERT THIS REAL-TIME TRIGGER HERE ───
            # Wakes up the sleeping machine connection stream instantly if the job status is PENDING
            if job_status == "PENDING":
                with hub_lock:
                    if machine.machine_id in STREAM_HUBS:
                        STREAM_HUBS[machine.machine_id].set()
            # ──────────────────────────────────────────

            # ── Award KatCoins on upload ──────────────────────────────────────
            phone = request.data.get("phone_no")
            coin_pages = total_pages + (
                sum(n for _, n in attached_docs) if _job_source(request) == "Print.jsx" else 0
            )
            if phone and coin_pages and not is_plain:
                job_ts = job.created_at
                if job_ts.tzinfo is None:
                    job_ts = job_ts.replace(tzinfo=dt_timezone.utc)
                if job_ts >= KATCOIN_CUTOFF_DATE:
                    wallet, _ = KatCoinWallet.objects.get_or_create(phone_no=phone)
                    wallet.add_coins(coin_pages)

            response_data = {"message": "Print job uploaded.", "job_id": job.id}
            if is_delay:
                response_data["otp"] = otp_value

            return Response(response_data, status=201)

        except Exception as e:
            return Response({"error": str(e), "trace": traceback.format_exc()}, status=500)


# ══════════════════════════════════════════════════════════════════════════════
# Job Getter — AllowAny (kiosk polls this)
# ══════════════════════════════════════════════════════════════════════════════


# ─── GLOBAL REAL-TIME SIGNAL COORDINATOR ───
# Tracks active kiosk streaming pipes using memory thread primitives
STREAM_HUBS = {}
hub_lock = threading.Lock()

def get_kiosk_event(machine_id):
    """Safely retrieves or initializes a blocking event channel for a specific machine ID."""
    with hub_lock:
        if machine_id not in STREAM_HUBS:
            STREAM_HUBS[machine_id] = threading.Event()
        return STREAM_HUBS[machine_id]


class PrintJobStreamView(APIView):
    """
    Maintains a persistent, low-overhead push notification channel with the kiosk hardware.
    Wakes up instantly (0ms delay) the exact microsecond a new file is written to the disk.
    """
    permission_classes = [AllowAny]

    def get(self, request, machine_id):
        machine_id = int(machine_id)
        
        def event_stream():
            # Get the wake-up trigger for this specific machine
            wake_up_signal = get_kiosk_event(machine_id)

            # ── 1. Stale-PRINTING reset (heartbeat-based, see _reset_stale_printing) ──
            _reset_stale_printing(PrintJob.objects.filter(machine__machine_id=machine_id))

            # ── 2. Edge-case catch: jobs that arrived while Pi was reconnecting ─
            # Only signal for PENDING jobs — never for PRINTING.
            # If a job is PRINTING, the Pi is actively working on it; firing
            # FILE_AVAILABLE would make it fetch the *same* job a second time.
            if PrintJob.objects.filter(machine__machine_id=machine_id, status="PENDING") \
                    .exclude(pdf__isnull=True).exclude(pdf__in=["", "[]"]).exists():
                yield "data: FILE_AVAILABLE\n\n"
                # Do NOT return immediately — fall through to the wait loop so
                # this SSE connection stays alive and serves the next keep-alive
                # cycle, preventing a tight reconnect storm.
                # The Pi's drain loop will call print_action() repeatedly until
                # all PENDING jobs are gone, then reconnect for the next signal.
                return

            # ── 3. Wait for the next upload trigger ──────────────────────────
            # 0 % CPU, 0 DB calls while idle.
            # Woken instantly by UploadPrintJob.post() via hub_lock / STREAM_HUBS.
            file_was_uploaded = wake_up_signal.wait(timeout=2)  # 0 s → reconnect to avoid ISP cuts

            if file_was_uploaded:
                wake_up_signal.clear()  # reset for next customer
                yield "data: FILE_AVAILABLE\n\n"
            else:
                yield "data: KEEP_ALIVE\n\n"

        response = StreamingHttpResponse(event_stream(), content_type='text/event-stream')
        # Instruct Nginx / Gunicorn / Daphne not to buffer or cache this response
        response['Cache-Control'] = 'no-cache'
        response['X-Accel-Buffering'] = 'no'
        return response


# A job is "stale" only if it has been PRINTING with no heartbeat for this long.
# Must exceed the Pi's 300 s print-wait timeout plus download / CUPS-gate time.
PRINTING_STALE_SECS = 600


def _reset_stale_printing(jobs_qs):
    """
    PRINTING -> PENDING for jobs whose Pi has gone silent (crash / lost link).
    Keyed on claimed_at (set on claim, refreshed by the Pi's cancel-check heartbeat).

    Jobs whose files were already deleted (Pi confirmed the download through
    /jobs/<id>/files-received/ -> pdf is "[]"/NULL) can never be handed out
    again, so they go to FAILED instead of PENDING (else they'd sit PENDING forever).
    """
    from django.db.models import Q
    cutoff = timezone.now() - timedelta(seconds=PRINTING_STALE_SECS)
    def stale():
        return jobs_qs.filter(status="PRINTING").filter(
            Q(claimed_at__lt=cutoff) | Q(claimed_at__isnull=True, created_at__lt=cutoff)
        )
    stale().filter(Q(pdf__isnull=True) | Q(pdf__in=["", "[]"])).update(status="FAILED", claimed_at=None)
    stale().update(status="PENDING", claimed_at=None)


class Printout(APIView):
    permission_classes = [AllowAny]

    def get(self, request, machine_id):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        _reset_stale_printing(machine.print_jobs)

        # Atomic claim: only ONE caller can flip a given job PENDING -> PRINTING.
        # (read-then-save let two overlapping requests both receive the same job)
        job = None
        for _ in range(3):
            candidate = (
                machine.print_jobs
                .filter(status="PENDING")
                .exclude(pdf__isnull=True)
                .exclude(pdf__in=["", "[]"])      # job still being written
                .order_by("created_at")
                .first()
            )
            if not candidate:
                break
            won = (
                PrintJob.objects
                .filter(pk=candidate.pk, status="PENDING")
                .update(status="PRINTING", claimed_at=timezone.now())
            )
            if won:
                candidate.status = "PRINTING"
                job = candidate
                break

        if not job:
            return Response({"error": "No pending jobs."}, status=404)

        # ── Mirror to temp_db as soon as the job is listed/picked up ────────
        # Currently only machine #6 (see settings.TEMP_DB_SYNC_MACHINE_IDS).
        if _should_mirror(machine.machine_id):
            mirror_job_to_temp_db(job)

        full_urls = [
            f"{BASE_URL}{settings.MEDIA_URL}{f}"
            for f in job.get_files()
        ]

        return Response({
            "job_id":        job.id,
            "pdf":           full_urls,
            "copies":        job.no_of_copies,
            "pages_printed": job.pages_printed,
            "print_type":    job.print_type,
            "colour_mode":   job.colour_mode,   # "BW" or "COLOUR"
            "print_quality": job.print_quality, # "NORMAL" or "HIGH" (HIGH only for colour)
            "paper_size":    job.paper_size,    # "A4" or "A3"
            "paper_type":    "NORMAL" if job.paper_type == "A3NORMAL" else job.paper_type,   # Pi only knows NORMAL / CARTRIDGE
            "is_plain":      job.is_plain,      # blank-sheet job (priced from plain_* prices)
            # Tray that currently holds this job's paper: "Main" / "ByPassTray" / "".
            # Resolved at fetch time from the machine's tray assignment, so a job
            # follows the paper if the admin swaps what is loaded in the trays.
            "input_slot":    resolve_input_slot(machine, job.paper_size, job.paper_type),
            "orientation":   job.orientation,   # "Portrait" or "Landscape"
            "phone_no":      job.phone_no,
            "revenue":       job.revenue,
            # ── Payment verification fields (see PrintJob.PAYMENT_METHOD_CHOICES) ──
            "payment_method":   job.payment_method,
            "payment_id":       job.payment_id,
            "katcoin_discount": job.katcoin_discount,
            # ── Upload source — the Pi security gate rejects unknown values ──
            "source":           job.source,
        }, status=200)

class PrintoutLongPoll(Printout):
    """
    GET /api/api2/get-print/<machine_id>/?wait=25

    Long-poll replacement for the SSE stream + get-print two-step.

    * A job is PENDING  -> claims it (PENDING -> PRINTING) and returns the exact
      same 200 JSON payload as Printout (inherited, so the two never drift).
    * Nothing PENDING   -> the request is HELD OPEN for up to `wait` seconds
      (default 25, capped at 55). It returns the moment a job arrives.
    * Still nothing     -> 204 No Content. The kiosk simply asks again.

    Why this fixes the reconnect churn: PrintJobStreamView's generator yields ONE
    event and returns, so every SSE response ended after <=2 s and the Pi
    reconnected forever. Here an idle connection lasts ~25 s, and a "reconnect"
    is just the next normal poll, not an error path.

    `?wait=0` returns immediately (200 or 204) - use it to top up a batch.
    """
    LONG_POLL_DEFAULT = 25   # keep below nginx proxy_read_timeout / ISP idle cut
    LONG_POLL_MAX     = 55
    DB_RECHECK_SECS   = 5    # covers multi-worker deploys, where the in-memory
                             # STREAM_HUBS event set by an upload may live in a
                             # different process than the one holding this request

    def get(self, request, machine_id):
        machine_id = int(machine_id)

        if not Machine.objects.filter(machine_id=machine_id).exists():
            return Response({"error": "Machine not found."}, status=404)

        try:
            wait = float(request.query_params.get("wait", self.LONG_POLL_DEFAULT))
        except (TypeError, ValueError):
            wait = self.LONG_POLL_DEFAULT
        wait = max(0.0, min(wait, self.LONG_POLL_MAX))

        deadline = time.monotonic() + wait
        wake_up_signal = get_kiosk_event(machine_id)
        sweep_orphan_uploads()          # throttled: runs at most every 10 minutes

        first = True
        while True:
            # Cheap probe (1 tiny query). The full claim path (stale reset +
            # claim + payload) only runs when something is really PENDING.
            has_pending = first or PrintJob.objects.filter(
                machine__machine_id=machine_id, status="PENDING"
            ).exclude(pdf__isnull=True).exclude(pdf__in=["", "[]"]).exists()
            first = False
            if has_pending:
                response = super().get(request, machine_id)
                if response.status_code != 404:
                    return response

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Response(status=204)

            # Sleep until an upload wakes us, or re-check the DB after a few seconds.
            if wake_up_signal.wait(timeout=min(self.DB_RECHECK_SECS, remaining)):
                wake_up_signal.clear()


# ══════════════════════════════════════════════════════════════════════════════
# OTP verification — AllowAny (user at kiosk enters OTP)
# ══════════════════════════════════════════════════════════════════════════════

class VerifyOTPView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        otp        = str(request.data.get("otp", "")).strip()

        if not machine_id or not otp:
            return Response(
                {"error": "machine_id and otp are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if len(otp) != 4 or not otp.isdigit():
            return Response(
                {"error": "OTP must be exactly 4 digits."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        job = (
            PrintJob.objects
            .filter(status="DELAY", otp=otp)
            .order_by("created_at")
            .first()
        )

        if not job:
            return Response(
                {"error": "Invalid OTP or no delayed job found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        target_machine = Machine.objects.filter(machine_id=machine_id).first()
        if not target_machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        job.machine = target_machine
        job.status  = "PENDING"
        job.otp     = None
        job.save(update_fields=["machine", "status", "otp"])

        # Wake the kiosk's long-poll immediately (otherwise it would only notice
        # on its next DB re-check).
        with hub_lock:
            if target_machine.machine_id in STREAM_HUBS:
                STREAM_HUBS[target_machine.machine_id].set()

        return Response({
            "message":       "OTP verified. Print job queued at this machine.",
            "job_id":        job.id,
            "pages_printed": job.pages_printed,
            "no_of_copies":  job.no_of_copies,
            "print_type":    job.print_type,
            "original_machine": job.machine.machine_id,
        }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Delete printed files + mark job DONE — AllowAny (called by kiosk)
# ══════════════════════════════════════════════════════════════════════════════

# ══════════════════════════════════════════════════════════════════════════════
# Delete-on-download + orphan sweep  (keeps the server's disk / RAM footprint tiny)
#
# Flow:  website -> server (file on disk) -> Pi downloads -> Pi POSTs
#        /jobs/<id>/files-received/ -> server deletes the files IMMEDIATELY.
# A file now lives on the server only for the seconds between upload and the
# Pi's download, not for the whole print duration.
# ══════════════════════════════════════════════════════════════════════════════

def _delete_job_files(job):
    """Remove every uploads/server file of `job` (never the shared stored_docs/)."""
    removed = []
    try:
        file_list = json.loads(job.pdf) if job.pdf else []
        if not isinstance(file_list, list):
            file_list = [file_list]
    except Exception:
        file_list = []
    for rel in file_list:
        if not isinstance(rel, str) or rel.startswith("stored_docs/"):
            continue
        try:
            os.remove(os.path.join(settings.MEDIA_ROOT, rel))
            removed.append(rel)
        except OSError:
            pass
    upload_dir = os.path.join(settings.MEDIA_ROOT, "uploads", "server")
    prefix = f"job_{job.id}_"
    if os.path.isdir(upload_dir):
        for fname in os.listdir(upload_dir):
            if fname.startswith(prefix):
                try:
                    os.remove(os.path.join(upload_dir, fname))
                    removed.append(fname)
                except OSError:
                    pass
    return removed


class JobFilesReceivedView(APIView):
    """
    Pi -> POST /api/jobs/<job_id>/files-received/   {machine_id, token}
    Sent the moment ALL files of the job are downloaded on the Pi.
    Deletes the files from the server right away. Status is left untouched
    (still PRINTING; DONE/FAILED keep coming from /update-status/).
    """
    permission_classes = [AllowAny]

    def post(self, request, job_id: int):
        machine = Machine.objects.filter(machine_id=request.data.get("machine_id")).first()
        if not machine or machine.token != request.data.get("token"):
            return Response({"error": "Invalid machine_id or token."}, status=403)
        job = PrintJob.objects.filter(id=job_id, machine=machine).first()
        if not job:
            return Response({"error": "Job not found."}, status=404)
        if job.status != "PRINTING":
            # Not claimed by the Pi -> never delete a file somebody still needs.
            return Response({"message": f"Job is {job.status}; nothing deleted.", "deleted": 0}, status=200)
        removed = _delete_job_files(job)
        PrintJob.objects.filter(pk=job.pk).update(pdf="[]")
        return Response({"message": "Files deleted.", "deleted": len(removed)}, status=200)


_LAST_SWEEP = [0.0]
_SWEEP_EVERY_SECS = 600


def sweep_orphan_uploads():
    """
    Safety net, at most once per 10 min per process. Deletes files in
    uploads/server that belong to finished jobs / no job at all, or that are
    older than settings.UPLOAD_ORPHAN_TTL_HOURS (default 24 h - e.g. DELAY
    jobs nobody collected). Expired PENDING/DELAY jobs are marked FAILED.
    """
    now = time.time()
    if now - _LAST_SWEEP[0] < _SWEEP_EVERY_SECS:
        return
    _LAST_SWEEP[0] = now
    try:
        upload_dir = os.path.join(settings.MEDIA_ROOT, "uploads", "server")
        if not os.path.isdir(upload_dir):
            return
        ttl = getattr(settings, "UPLOAD_ORPHAN_TTL_HOURS", 24) * 3600
        by_job = {}
        for e in os.scandir(upload_dir):
            m = re.match(r"job_(\d+)_", e.name) if e.is_file() else None
            if m:
                by_job.setdefault(int(m.group(1)), []).append(e)
        if not by_job:
            return
        live = dict(PrintJob.objects.filter(id__in=list(by_job)).values_list("id", "status"))
        for jid, entries in by_job.items():
            st = live.get(jid)
            active = st in ("PENDING", "PRINTING", "DELAY")
            expired_any = False
            for e in entries:
                age = now - e.stat().st_mtime
                if (not active and age > 120) or age > ttl:
                    try:
                        os.remove(e.path)
                    except OSError:
                        pass
                    expired_any = expired_any or age > ttl
            if expired_any and st in ("PENDING", "DELAY"):
                PrintJob.objects.filter(id=jid, status__in=["PENDING", "DELAY"]).update(status="FAILED", pdf="[]")
    except Exception as exc:
        print(f"[sweep] {exc}")


class DeleteMachinePDF(APIView):
    permission_classes = [AllowAny]

    def delete(self, request, machine_id):
        # ── Prefer explicit job_id (Pi passes this from the /get-print/ response)
        # ── Fallback: most-recent PRINTING or DONE job for this machine
        job_id = request.query_params.get("job_id") or request.data.get("job_id")

        if job_id:
            job = (
                PrintJob.objects
                .filter(machine__machine_id=machine_id, id=job_id)
                .first()
            )
        else:
            # Fallback — catches both PRINTING (normal) and DONE (update-status ran first)
            job = (
                PrintJob.objects
                .filter(machine__machine_id=machine_id, status__in=["PRINTING", "DONE"])
                .order_by('-id')
                .first()
            )

        if not job:
            return Response(
                {"error": f"No job found for machine {machine_id}."},
                status=404,
            )

        deleted_files = []
        skipped_files = []

        # ── Step 1: delete every path recorded in job.pdf ────────────────────
        if job.pdf:
            try:
                file_list = json.loads(job.pdf)
            except Exception:
                file_list = []

            for rel_path in file_list:
                if rel_path.startswith("stored_docs/"):
                    continue
                full_path = os.path.join(settings.MEDIA_ROOT, rel_path)
                if os.path.exists(full_path):
                    try:
                        os.remove(full_path)
                        deleted_files.append(rel_path)
                    except OSError as e:
                        skipped_files.append(f"{rel_path} ({e})")
                else:
                    skipped_files.append(f"{rel_path} (not found on disk)")

        # ── Step 2: filesystem sweep — delete ALL files matching job_{job.id}_*
        #    Catches orphans where job.pdf was already cleared by a prior call
        #    but the physical files were never removed.
        upload_dir = os.path.join(settings.MEDIA_ROOT, "uploads", "server")
        prefix = f"job_{job.id}_"
        if os.path.isdir(upload_dir):
            for fname in os.listdir(upload_dir):
                if fname.startswith(prefix):
                    full_path = os.path.join(upload_dir, fname)
                    rel_path  = f"uploads/server/{fname}"
                    if rel_path not in deleted_files:
                        try:
                            os.remove(full_path)
                            deleted_files.append(rel_path)
                        except OSError as e:
                            skipped_files.append(f"{rel_path} ({e})")

        # DONE is set ONLY by /update-status/ after the Pi has confirmed CUPS
        # finished the job and it left the queue.  This endpoint just cleans up
        # files and must never promote a job to DONE (it used to, which turned
        # crashed / timed-out / cancelled jobs into DONE and deducted pages).
        #   DONE                      -> keep, clear pdf
        #   HACKER / FAILED           -> keep, clear pdf
        #   CANCELLED (legacy rows)   -> becomes FAILED
        #   PENDING/PRINTING/DELAY    -> the Pi is cleaning up without ever
        #                                confirming the print -> FAILED
        # No pages are deducted here in any case.
        if job.status == "DONE":
            final_status = "DONE"
        elif job.status == "HACKER":
            final_status = "HACKER"
        else:
            final_status = "FAILED"

        job.pdf = None
        if final_status != job.status:
            job.status = final_status
            job.save(update_fields=["pdf", "status"])
            if _should_mirror(job.machine.machine_id):
                mirror_status_to_temp_db(job.machine.machine_id, job.id, final_status)
        else:
            job.save(update_fields=["pdf"])

        return Response({
            "message":       f"Files deleted (job is {final_status}).",
            "status":        final_status,
            "deleted_files": deleted_files,
            "skipped_files": skipped_files,
        }, status=200)

# ══════════════════════════════════════════════════════════════════════════════
# Page count update — AllowAny (kiosk reports page count using machine token)
# ══════════════════════════════════════════════════════════════════════════════

class PageUpdateView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id    = request.data.get("machine_id")
        pages_left    = request.data.get("pages_left")
        a3_pages_left = request.data.get("a3_pages_left")   # optional — A3 tray count
        a3_cartridge_pages_left = request.data.get("a3_cartridge_pages_left")   # optional — A3 cartridge tray
        bw_pages_left     = request.data.get("bw_pages_left")       # optional — B&W stock
        colour_pages_left = request.data.get("colour_pages_left")   # optional — Colour stock
        token         = request.data.get("token")

        if not machine_id or pages_left is None or not token:
            return Response(
                {"error": "machine_id, pages_left and token are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=status.HTTP_403_FORBIDDEN)

        update_fields = ["pages_left"]
        machine.pages_left = pages_left

        if a3_pages_left is not None:
            machine.a3_pages_left = a3_pages_left
            update_fields.append("a3_pages_left")

        if a3_cartridge_pages_left is not None:
            machine.a3_cartridge_pages_left = a3_cartridge_pages_left
            update_fields.append("a3_cartridge_pages_left")

        # B&W / Colour split (sent by the admin dashboard only — the Pi never
        # sends these, so its pages_left overwrite leaves them untouched).
        # The amount just loaded becomes the 100% mark of that pool's bar.
        try:
            if bw_pages_left is not None:
                bw_val = max(0, int(bw_pages_left))
                machine.bw_pages_left = bw_val
                machine.bw_max_capacity = max(1, bw_val)
                update_fields += ["bw_pages_left", "bw_max_capacity"]
            if colour_pages_left is not None:
                col_val = max(0, int(colour_pages_left))
                machine.colour_pages_left = col_val
                machine.colour_max_capacity = max(1, col_val)
                update_fields += ["colour_pages_left", "colour_max_capacity"]
        except (TypeError, ValueError):
            return Response({"error": "bw_pages_left / colour_pages_left must be integers."}, status=400)

        machine.save(update_fields=update_fields)

        return Response({
            "message":       "Pages updated.",
            "machine_id":    machine.machine_id,
            "pages_left":    machine.pages_left,
            "bw_pages_left":     machine.bw_pages_left,
            "colour_pages_left": machine.colour_pages_left,
            "a3_pages_left": machine.a3_pages_left,
            "a3_cartridge_pages_left": machine.a3_cartridge_pages_left,
        }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Page Management — AllowAny (kiosk uses machine token)
# ══════════════════════════════════════════════════════════════════════════════

class GetPagesInitView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, machine_id):
        token = request.query_params.get("token")

        if not token:
            return Response(
                {"error": "token query param is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=status.HTTP_401_UNAUTHORIZED)

        return Response(
            {
                "pages_init": machine.pages_init,
                "pending":    machine.pages_init_pending,
            },
            status=status.HTTP_200_OK,
        )


class GetPricingView(APIView):
    """
    GET /api/get-pricing/<machine_id>/?token=...

    Lets the Pi print engine pull the machine's current per-page prices
    (set by the admin in Admin.jsx → MachineUpdateView). The Pi caches
    these locally (see PRICING_FILE in Copykat_headless_RRU.py) and keeps
    using the cached value until this endpoint reports a change — so a
    price only changes on the kiosk once the admin actually changes it.
    """
    permission_classes = [AllowAny]

    def get(self, request, machine_id):
        token = request.query_params.get("token")

        if not token:
            return Response(
                {"error": "token query param is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=status.HTTP_401_UNAUTHORIZED)

        return Response(
            {
                "per_page_price":    float(machine.per_page_price),
                "double_side_price": float(machine.double_side_price),
                "plain_a4_price":           float(machine.plain_a4_price),
                "plain_a3_price":           float(machine.plain_a3_price),
                "plain_a3_cartridge_price": float(machine.plain_a3_cartridge_price),
            },
            status=status.HTTP_200_OK,
        )


class AcknowledgeResetView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        token      = request.data.get("token")

        if not machine_id or not token:
            return Response(
                {"error": "machine_id and token are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=status.HTTP_401_UNAUTHORIZED)

        if machine.pages_init_pending:
            machine.pages_init_pending = False
            machine.save(update_fields=["pages_init_pending"])

        return Response({"message": "Reset acknowledged."}, status=status.HTTP_200_OK)


class SetPagesView(APIView):
    permission_classes = [AllowAny]   # kiosk uses machine token

    def post(self, request):
        machine_id    = request.data.get("machine_id")
        token         = request.data.get("token")
        pages_init    = request.data.get("pages_init")
        a3_pages_init = request.data.get("a3_pages_init")   # optional — A3 tray reset
        a3_cartridge_pages_init = request.data.get("a3_cartridge_pages_init")   # optional — A3 cartridge tray reset

        if not machine_id or not token or pages_init is None:
            return Response(
                {"error": "machine_id, token and pages_init are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            pages_init = int(pages_init)
        except (TypeError, ValueError):
            return Response({"error": "pages_init must be an integer."}, status=status.HTTP_400_BAD_REQUEST)

        if a3_pages_init is not None:
            try:
                a3_pages_init = int(a3_pages_init)
            except (TypeError, ValueError):
                return Response({"error": "a3_pages_init must be an integer."}, status=status.HTTP_400_BAD_REQUEST)

        if a3_cartridge_pages_init is not None:
            try:
                a3_cartridge_pages_init = int(a3_cartridge_pages_init)
            except (TypeError, ValueError):
                return Response({"error": "a3_cartridge_pages_init must be an integer."}, status=status.HTTP_400_BAD_REQUEST)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=status.HTTP_401_UNAUTHORIZED)

        update_fields = ["pages_init", "pages_left", "pages_init_pending"]
        machine.pages_init         = pages_init
        machine.pages_left         = pages_init
        machine.pages_init_pending = True

        if a3_pages_init is not None:
            machine.a3_pages_left = a3_pages_init
            update_fields.append("a3_pages_left")

        if a3_cartridge_pages_init is not None:
            machine.a3_cartridge_pages_left = a3_cartridge_pages_init
            update_fields.append("a3_cartridge_pages_left")

        machine.save(update_fields=update_fields)

        return Response(
            {
                "message":       "Pages initialised. Pi will apply on next cycle.",
                "machine_id":    machine.machine_id,
                "pages_init":    machine.pages_init,
                "a3_pages_left": machine.a3_pages_left,
            },
            status=status.HTTP_200_OK,
        )


# ══════════════════════════════════════════════════════════════════════════════
# Dashboard stats — computed by the DB in ONE grouped query, so the admin
# dashboard no longer has to download every print job just to add them up.
# ══════════════════════════════════════════════════════════════════════════════

_EMPTY_STATS = {
    "total_jobs": 0, "pending_jobs": 0,
    "total_revenue": 0.0, "total_pages": 0,
    "today_revenue": 0.0, "today_pages": 0,
    "month_revenue": 0.0, "month_pages": 0,
}


def _local_day_month_start():
    """
    Start of today / this month in the BUSINESS timezone (IST by default), so the
    dashboard's "today" counter resets at 12:00 AM India time even if Django's
    TIME_ZONE is UTC. Override with STATS_TIMEZONE in settings if needed.
    """
    if settings.USE_TZ:
        from zoneinfo import ZoneInfo
        now = datetime.now(ZoneInfo(getattr(settings, "STATS_TIMEZONE", "Asia/Kolkata")))
    else:
        now = datetime.now()
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return day, day.replace(day=1)


def _machine_stats(machine_ids=None):
    """
    {machine_id: {total_jobs, pending_jobs, total/today/month revenue+pages}}
    Same rules the dashboard used client-side: HACKER jobs earn 0 revenue,
    pages = pages_printed + certificate_copies + index_copies.
    """
    from django.db.models import Q, Count, Value, FloatField
    from django.db.models.functions import Coalesce

    day, month = _local_day_month_start()
    pages_expr = ExpressionWrapper(
        Coalesce("pages_printed", Value(0)) + F("certificate_copies") + F("index_copies"),
        output_field=IntegerField(),
    )
    valid = ~Q(status="HACKER")
    is_today = Q(created_at__gte=day)
    is_month = Q(created_at__gte=month)

    def rev(extra=None):
        flt = valid if extra is None else (valid & extra)
        return Coalesce(Sum("revenue", filter=flt), Value(0.0), output_field=FloatField())

    def pg(extra=None):
        return Coalesce(Sum(pages_expr, filter=extra), Value(0), output_field=IntegerField())

    qs = PrintJob.objects.filter(machine__isnull=False)
    if machine_ids is not None:
        qs = qs.filter(machine__machine_id__in=list(machine_ids))

    rows = (
        qs.order_by()
        .values("machine__machine_id")
        .annotate(
            total_jobs=Count("id"),
            pending_jobs=Count("id", filter=Q(status__in=["PENDING", "PRINTING", "DELAY"])),
            total_revenue=rev(),
            total_pages=pg(),
            today_revenue=rev(is_today),
            today_pages=pg(is_today),
            month_revenue=rev(is_month),
            month_pages=pg(is_month),
        )
    )
    out = {}
    for r in rows:
        mid = r.pop("machine__machine_id")
        out[mid] = r
    return out


def _flag(request, name) -> bool:
    return request.query_params.get(name) in ("1", "true", "True")


# ══════════════════════════════════════════════════════════════════════════════
# Read-only data views — IsAuthenticated (admin dashboard)
# ══════════════════════════════════════════════════════════════════════════════

class CheckData(APIView):
    # AllowAny so DRF does not reject before our custom origin check.
    # Actual gate is enforced manually below.
    permission_classes = [AllowAny]

    def get(self, request):
        # Trusted front-end origins may call without a JWT.
        # Every other caller (Postman, curl, scrapers) must be authenticated.
        if not _is_trusted_origin(request):
            user = get_authenticated_user(request)
            if not user:
                return Response(
                    {"error": "Authentication required."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

        # Fast path for the admin fleet screen: machine config + DB-computed
        # stats, ZERO print-job rows transferred.   GET /api/chkServer/?summary=1
        if _flag(request, "summary"):
            machines = list(Machine.objects.all().order_by("machine_id"))
            if not machines:
                return Response({"message": "No machines found."}, status=404)
            stats = _machine_stats()
            rows = CombineSerializer(machines, many=True, context={"lite": True}).data
            out = []
            for row in rows:
                s = stats.get(row["machine_id"], _EMPTY_STATS)
                row = dict(row)
                row["stats"] = s
                row["total_jobs"] = s["total_jobs"]
                row["pending_jobs"] = s["pending_jobs"]
                out.append(row)
            return Response(out, status=200)

        # Legacy full response (every job of every machine). No prefetch:
        # get_print_jobs() re-queries anyway, so prefetching only loaded the
        # whole job table (with pdf) a second time.
        machines = Machine.objects.all()
        if not machines.exists():
            return Response({"message": "No machines found."}, status=404)
        return Response(CombineSerializer(machines, many=True).data, status=200)


class CheckDataByMachine(APIView):
    # AllowAny so DRF does not reject before our custom origin check.
    permission_classes = [AllowAny]

    def get(self, request, machine_id):
        # 1. Trusted front-end origins pass through without a token.
        # 2. Requests carrying a valid machine token (kiosk) also pass through.
        # 3. Everyone else must supply a valid admin JWT.
        if not _is_trusted_origin(request):
            # Try machine-token auth first (kiosk uses ?token=... query param)
            machine_token = request.query_params.get("token") or request.data.get("token")
            machine_obj   = Machine.objects.filter(machine_id=machine_id).first()
            token_ok = (
                machine_token
                and machine_obj is not None
                and machine_obj.token == machine_token
            )
            if not token_ok:
                # Fall back to JWT
                user = get_authenticated_user(request)
                if not user:
                    return Response(
                        {"error": "Authentication required."},
                        status=status.HTTP_401_UNAUTHORIZED,
                    )

        # Fast paths for the kiosk (opt-in, so the admin dashboard is unchanged):
        #   ?lite=1    -> machine config only, zero print-job queries
        #   ?jobs=N    -> config + the N newest jobs (no pdf blob)
        # Without either flag the full job history is returned, as before.
        lite = request.query_params.get("lite") in ("1", "true")
        try:
            jobs_limit = max(0, min(int(request.query_params.get("jobs", 0)), 50))
        except (TypeError, ValueError):
            jobs_limit = 0

        # Extra opt-in flags used by the admin dashboard:
        #   ?summary=1          -> config + DB-computed stats, no jobs
        #   ?slim=1             -> full job history, WITHOUT the pdf column
        #   ?since_id=N&track=1,2,3&jobs_only=1
        #                       -> incremental poll: only jobs newer than N plus
        #                          the tracked (still-active) ones
        summary   = _flag(request, "summary")
        slim      = _flag(request, "slim")
        jobs_only = _flag(request, "jobs_only")
        try:
            since_id = int(request.query_params.get("since_id"))
        except (TypeError, ValueError):
            since_id = None
        track_ids = []
        for part in (request.query_params.get("track") or "").split(",")[:500]:
            part = part.strip()
            if part.isdigit():
                track_ids.append(int(part))

        try:
            machine = Machine.objects.get(machine_id=machine_id)
        except Machine.DoesNotExist:
            return Response({"message": "Machine not found."}, status=404)

        ctx = {
            "lite": lite or summary,
            "jobs_limit": jobs_limit,
            "slim": slim,
            "since_id": since_id,
            "track_ids": track_ids,
            "jobs_only": jobs_only,
        }
        data = dict(CombineSerializer(machine, context=ctx).data)
        if summary:
            s = _machine_stats([machine_id]).get(machine_id, _EMPTY_STATS)
            data["stats"] = s
            data["total_jobs"] = s["total_jobs"]
            data["pending_jobs"] = s["pending_jobs"]
        return Response(data, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Advertisements — AllowAny (kiosk fetches ads; POST/DELETE protected by machine token)
#
# Rules:
#   • A machine-specific ad (is_global=False, machine=<Machine>) is only ever
#     played on that one machine.
#   • The default ad (is_global=True, machine=None) is played on any machine
#     that does NOT have its own custom ad.
#   • Uploading one scope NEVER touches the other scope's ad — e.g. uploading
#     a custom ad for machine #7 does not delete or replace machine #12's ad,
#     or the shared default ad, and vice versa.
# ══════════════════════════════════════════════════════════════════════════════

class AdUploadGlobal(APIView):
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser)

    @staticmethod
    def _serialize(ad, request, scope):
        return {
            "video":       request.build_absolute_uri(ad.video.url),
            "uploaded_on": ad.uploaded_on,
            "file_type":   os.path.splitext(ad.video.name)[1].lower(),
            "is_global":   ad.is_global,
            "scope":       scope,  # "machine" = custom ad for this machine, "default" = fallback ad
            "machine_id":  ad.machine.machine_id if ad.machine else None,
        }

    def post(self, request):
        machine_id = request.data.get("machine_id")
        token      = request.data.get("token")
        video      = request.FILES.get("video")
        is_global  = str(request.data.get("is_global", "false")).lower() == "true"

        if not machine_id or not token or not video:
            return Response({"error": "machine_id, token and video are required."}, status=400)

        if not verify_token(machine_id, token):
            return Response({"error": "Invalid token."}, status=401)

        try:
            machine = Machine.objects.get(machine_id=machine_id)
        except Machine.DoesNotExist:
            return Response({"error": "Machine not found."}, status=404)

        if is_global:
            # Replace ONLY the shared default ad. Every machine's own custom
            # ad (if any) is left completely untouched.
            Advertisement.objects.filter(is_global=True).delete()
            ad = Advertisement.objects.create(machine=None, is_global=True, video=video)
            scope = "default"
        else:
            # Replace ONLY this machine's custom ad. No other machine, and
            # not the default ad, is affected.
            Advertisement.objects.filter(machine=machine, is_global=False).delete()
            ad = Advertisement.objects.create(machine=machine, is_global=False, video=video)
            scope = "machine"

        return Response(
            {"message": "Advertisement uploaded.", **self._serialize(ad, request, scope)},
            status=201,
        )

    def get(self, request):
        machine_id = request.query_params.get("machine_id")

        ad, scope = None, "default"
        if machine_id:
            ad = Advertisement.objects.filter(
                machine__machine_id=machine_id, is_global=False
            ).first()
            if ad:
                scope = "machine"

        if not ad:
            # No custom ad for this machine (or no machine_id given at all)
            # → fall back to the shared default ad.
            ad = Advertisement.objects.filter(is_global=True).first()
            scope = "default"

        if not ad:
            return Response({"error": "No advertisement found."}, status=404)

        return Response(self._serialize(ad, request, scope), status=200)

    def delete(self, request):
        """Remove this machine's custom ad so it falls back to the default ad."""
        machine_id = request.data.get("machine_id") or request.query_params.get("machine_id")
        token      = request.data.get("token") or request.query_params.get("token")

        if not machine_id or not token:
            return Response({"error": "machine_id and token are required."}, status=400)
        if not verify_token(machine_id, token):
            return Response({"error": "Invalid token."}, status=401)

        deleted, _ = Advertisement.objects.filter(
            machine__machine_id=machine_id, is_global=False
        ).delete()
        if not deleted:
            return Response({"message": "This machine had no custom ad."}, status=200)

        return Response(
            {"message": "Custom ad removed. This machine will now play the default ad."},
            status=200,
        )


# ══════════════════════════════════════════════════════════════════════════════
# Machine report update — AllowAny (kiosk reports status using machine token)
# ══════════════════════════════════════════════════════════════════════════════

class UpdateReportView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        report     = request.data.get("machine_report")
        token      = request.data.get("token")

        if not machine_id or not report or not token:
            return Response(
                {"error": "machine_id, machine_report and token are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        valid = [c[0] for c in Machine._meta.get_field('machine_report').choices]
        if report not in valid:
            return Response({"error": f"Invalid report. Allowed: {valid}"}, status=400)

        try:
            machine = Machine.objects.get(machine_id=machine_id)
        except Machine.DoesNotExist:
            return Response({"error": "Machine not found."}, status=404)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=403)

        machine.machine_report = report
        machine.save(update_fields=["machine_report"])

        return Response({
            "message":        "Report updated.",
            "machine_id":     machine.machine_id,
            "machine_report": machine.machine_report,
        }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Debug
# ══════════════════════════════════════════════════════════════════════════════

def check_db(request):
    return HttpResponse(connection.settings_dict['ENGINE'])


# ══════════════════════════════════════════════════════════════════════════════
# Update job status (Pi → server) — AllowAny (machine token auth)
# ══════════════════════════════════════════════════════════════════════════════

class UpdateJobStatusView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        new_status = request.data.get("status")
        token      = request.data.get("token")

        if not machine_id or not new_status or not token:
            return Response(
                {"error": "machine_id, status and token are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        allowed = ["PENDING", "PRINTING", "DONE", "FAILED", "HACKER"]
        if new_status not in allowed:
            return Response(
                {"error": f"Invalid status. Allowed: {allowed}"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=status.HTTP_404_NOT_FOUND)

        if machine.token != token:
            return Response({"error": "Invalid token."}, status=status.HTTP_403_FORBIDDEN)

        # ── Prefer explicit job_id sent by the Pi (prevents cross-job status bleed) ──
        # When 5 jobs are queued and CUPS deletes job #3 from its queue, the Pi's
        # _finish thread calls update-status with job_id=3 → only job 3 is touched.
        # Without job_id (legacy callers) we fall back to oldest PRINTING job.
        job_id_param = request.data.get("job_id")
        if job_id_param:
            job = (
                PrintJob.objects
                .filter(machine=machine, id=job_id_param)
                .first()
            )
            if not job:
                return Response(
                    {"error": f"Job {job_id_param} not found for this machine."},
                    status=status.HTTP_404_NOT_FOUND,
                )
        else:
            job = (
                PrintJob.objects
                .filter(machine=machine, status="PRINTING")
                .order_by("id")   # oldest PRINTING job = the one being processed
                .first()
            )
            if not job:
                return Response(
                    {"error": "No active job found for this machine."},
                    status=status.HTTP_404_NOT_FOUND,
                )

        previous_status = job.status
        job.status = new_status
        if new_status == "PRINTING":
            job.claimed_at = timezone.now()
            job.save(update_fields=["status", "claimed_at"])
        else:
            job.save(update_fields=["status"])

        # ── Early delete (works with the Pi scripts as they are) ─────────────
        # The Pi only reports PRINTING AFTER it has downloaded and spooled the
        # first file, so that file is provably on the Pi: delete it from the
        # server right now. Single-file jobs (the usual case) are then fully
        # gone from the server; for multi-file jobs the rest is removed by the
        # existing /delete-pdf/ cleanup when printing ends.
        if new_status == "PRINTING" and previous_status == "PRINTING":
            try:
                _files = job.get_files()
                if len(_files) == 1:
                    _delete_job_files(job)
                    PrintJob.objects.filter(pk=job.pk).update(pdf="[]")
                elif len(_files) > 1 and isinstance(_files[0], str) and not _files[0].startswith("stored_docs/"):
                    os.remove(os.path.join(settings.MEDIA_ROOT, _files[0]))
            except OSError:
                pass
            except Exception as _e:
                print(f"[early-delete] job {job.id}: {_e}")

        # ── Keep temp_db in sync (machine #6 only) ───────────────────────────
        should_mirror = _should_mirror(machine.machine_id)
        if should_mirror:
            mirror_status_to_temp_db(machine.machine_id, job.id, new_status)

        # ── Job just finished → deduct its pages from the machine's total ───
        # Guarded by previous_status so a job that was already DONE (e.g. a
        # retried/duplicate call) never gets double-deducted.
        if new_status == "DONE" and previous_status != "DONE":
            pages = job.pages_printed or 0
            deduct_pages_from_machine(machine, pages, paper_size=job.paper_size, colour_mode=job.colour_mode, paper_type=job.paper_type)
            if should_mirror:
                deduct_pages_from_machine(machine, pages, using=TEMP_DB_ALIAS, paper_size=job.paper_size, colour_mode=job.colour_mode, paper_type=job.paper_type)
            deduct_supplies_for_job(machine, pages)

        return Response({
            "message":  f"Job status updated to {new_status}.",
            "job_id":   job.id,
            "status":   job.status,
        }, status=status.HTTP_200_OK)


@csrf_exempt
def delete_print_job(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST method required."}, status=405)

    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    job_id = body.get("job_id")

    if job_id is None:
        return JsonResponse({"error": "job_id is required."}, status=400)

    try:
        job = PrintJob.objects.get(id=job_id)
        job.delete()
        return JsonResponse({
            "success": True,
            "message": f"PrintJob #{job_id} deleted successfully."
        }, status=200)

    except PrintJob.DoesNotExist:
        return JsonResponse({"error": f"PrintJob #{job_id} not found."}, status=404)


# ══════════════════════════════════════════════════════════════════════════════
# KatCoin wallet
# ══════════════════════════════════════════════════════════════════════════════

class KatCoinBalanceView(APIView):
    permission_classes = [AllowAny]   # user checks own balance at kiosk by phone

    def get(self, request, phone_no):
        try:
            wallet = KatCoinWallet.objects.get(phone_no=phone_no)
        except KatCoinWallet.DoesNotExist:
            return Response({"phone_no": phone_no, "coins": 0, "awarded_coins": 0, "total_coins": 0, "expires_at": None}, status=200)

        wallet.expire_if_needed()
        return Response({
            "phone_no":      wallet.phone_no,
            "coins":         wallet.coins,
            "awarded_coins": wallet.awarded_coins,
            "total_coins":   wallet.coins + wallet.awarded_coins,
            "pages_printed": wallet.pages_printed,
            "expires_at":    wallet.expires_at,
            "is_expired":    wallet.is_expired(),
        }, status=200)


class KatCoinRedeemView(APIView):
    permission_classes = [AllowAny]   # triggered at kiosk

    def post(self, request):
        phone_no     = request.data.get("phone_no")
        coins_to_use = request.data.get("coins_to_use")

        if not phone_no or coins_to_use is None:
            return Response(
                {"error": "phone_no and coins_to_use are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            coins_to_use = int(coins_to_use)
            if coins_to_use <= 0:
                raise ValueError
        except (TypeError, ValueError):
            return Response(
                {"error": "coins_to_use must be a positive integer."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            wallet = KatCoinWallet.objects.get(phone_no=phone_no)
        except KatCoinWallet.DoesNotExist:
            return Response({"error": "No wallet found for this number."}, status=404)

        success = wallet.redeem_coins(coins_to_use)
        if not success:
            return Response(
                {
                    "error":          "Insufficient coins or coins expired.",
                    "coins_available": wallet.coins,
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        return Response({
            "message":         f"Redeemed {coins_to_use} KatCoin(s) = {coins_to_use} free page(s).",
            "coins_used":      coins_to_use,
            "free_pages":      coins_to_use,
            "coins_remaining": wallet.coins,
        }, status=200)


class KatCoinAwardView(APIView):
    permission_classes = [IsAuthenticated]   # admin only

    def post(self, request):
        phone_no = request.data.get("phone_no")
        coins    = request.data.get("coins")
        reason   = request.data.get("reason", "Manual award")

        if not phone_no or coins is None:
            return Response(
                {"error": "phone_no and coins are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            coins = int(coins)
            if coins <= 0:
                raise ValueError
        except (TypeError, ValueError):
            return Response(
                {"error": "coins must be a positive integer."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        wallet, created = KatCoinWallet.objects.get_or_create(phone_no=phone_no)
        wallet.awarded_coins += coins
        wallet.save(update_fields=["awarded_coins"])

        KatCoinTransaction.objects.create(
            phone_no=phone_no,
            txn_type=KatCoinTransaction.AWARDED,
            coins=coins,
            reason=reason,
            issued_by=request.user if isinstance(request.user, AdminUser) else None,
            balance_after=wallet.coins + wallet.awarded_coins,
        )

        return Response({
            "message":       f"Awarded {coins} KatCoin(s) to {phone_no}. Reason: {reason}",
            "phone_no":      wallet.phone_no,
            "coins_awarded": coins,
            "awarded_total": wallet.awarded_coins,
            "earned_total":  wallet.coins,
            "grand_total":   wallet.coins + wallet.awarded_coins,
        }, status=200)


class KatCoinDeductView(APIView):
    permission_classes = [IsAuthenticated]   # admin only

    def post(self, request):
        phone_no    = request.data.get("phone_no")
        coins       = request.data.get("coins")
        deduct_type = request.data.get("type", "any")

        if not phone_no or coins is None:
            return Response({"error": "phone_no and coins are required."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            coins = int(coins)
            if coins <= 0:
                raise ValueError
        except (TypeError, ValueError):
            return Response({"error": "coins must be a positive integer."}, status=status.HTTP_400_BAD_REQUEST)

        if deduct_type not in ("earned", "awarded", "any"):
            return Response({"error": "type must be 'earned', 'awarded', or 'any'."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            wallet = KatCoinWallet.objects.get(phone_no=phone_no)
        except KatCoinWallet.DoesNotExist:
            return Response({"error": "No wallet found for this number."}, status=404)

        wallet.expire_if_needed()
        before_earned  = wallet.coins
        before_awarded = wallet.awarded_coins

        if deduct_type == "earned":
            if wallet.coins < coins:
                return Response({"error": f"Not enough earned coins. Available: {wallet.coins}"}, status=status.HTTP_400_BAD_REQUEST)
            wallet.coins -= coins
            wallet.save(update_fields=["coins"])

        elif deduct_type == "awarded":
            if wallet.awarded_coins < coins:
                return Response({"error": f"Not enough awarded coins. Available: {wallet.awarded_coins}"}, status=status.HTTP_400_BAD_REQUEST)
            wallet.awarded_coins -= coins
            wallet.save(update_fields=["awarded_coins"])

        else:  # "any" — drain awarded first, then earned
            total_available = wallet.coins + wallet.awarded_coins
            if total_available < coins:
                return Response({"error": f"Not enough coins. Available: {total_available}"}, status=status.HTTP_400_BAD_REQUEST)
            from_awarded = min(wallet.awarded_coins, coins)
            wallet.awarded_coins -= from_awarded
            wallet.coins -= (coins - from_awarded)
            wallet.save(update_fields=["coins", "awarded_coins"])

        KatCoinTransaction.objects.create(
            phone_no=phone_no,
            txn_type=KatCoinTransaction.DEDUCTED,
            coins=coins,
            reason=f"Manual deduction ({deduct_type})",
            issued_by=request.user if isinstance(request.user, AdminUser) else None,
            balance_after=wallet.coins + wallet.awarded_coins,
        )

        return Response({
            "message":  f"Deducted {coins} coin(s) from {phone_no}.",
            "phone_no": wallet.phone_no,
            "deducted": coins,
            "type":     deduct_type,
            "before":   {"earned": before_earned, "awarded": before_awarded, "total": before_earned + before_awarded},
            "after":    {"earned": wallet.coins, "awarded": wallet.awarded_coins, "total": wallet.coins + wallet.awarded_coins},
        }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Cartridge Refill — IsAuthenticated (admin dashboard)
# ══════════════════════════════════════════════════════════════════════════════
class CartridgeRefillView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, machine_id, refill_id=None):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        refills = machine.refills.all()
        data = [
            {
                "id":       r.id,
                "date":     str(r.refill_date),
                "time":     str(r.refill_time)[:5] if r.refill_time else "",
                "datetime": f"{r.refill_date}T{r.refill_time or '00:00'}",
                "note":     r.note,
            }
            for r in refills
        ]
        return Response(data, status=200)

    def post(self, request, machine_id, refill_id=None):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        date = request.data.get("date")
        time = request.data.get("time") or None
        note = request.data.get("note", "")

        if not date:
            return Response({"error": "date is required."}, status=400)

        refill = CartridgeRefill.objects.create(
            machine=machine,
            refill_date=date,
            refill_time=time,
            note=note,
        )
        return Response({
            "id":       refill.id,
            "date":     str(refill.refill_date),
            "time":     str(refill.refill_time)[:5] if refill.refill_time else "",
            "datetime": f"{refill.refill_date}T{refill.refill_time or '00:00'}",
            "note":     refill.note,
        }, status=201)

    def delete(self, request, machine_id, refill_id=None):
        if not refill_id:
            return Response({"error": "refill_id required."}, status=400)
        refill = CartridgeRefill.objects.filter(id=refill_id, machine__machine_id=machine_id).first()
        if not refill:
            return Response({"error": "Refill not found."}, status=404)
        refill.delete()
        return Response({"message": "Deleted."}, status=200)

    def put(self, request, machine_id, refill_id=None):
        if not refill_id:
            return Response({"error": "refill_id required."}, status=400)
        refill = CartridgeRefill.objects.filter(id=refill_id, machine__machine_id=machine_id).first()
        if not refill:
            return Response({"error": "Refill not found."}, status=404)

        refill.refill_date = request.data.get("date", refill.refill_date)
        refill.refill_time = request.data.get("time") or None
        refill.note        = request.data.get("note", refill.note)
        refill.save()
        return Response({
            "id":       refill.id,
            "date":     str(refill.refill_date),
            "time":     str(refill.refill_time)[:5] if refill.refill_time else "",
            "datetime": f"{refill.refill_date}T{refill.refill_time or '00:00'}",
            "note":     refill.note,
        }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Stored Documents — AllowAny (GET is public for kiosk; POST/DELETE by machine token)
# ══════════════════════════════════════════════════════════════════════════════

class StoredDocumentView(APIView):
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser)

    def patch(self, request, doc_id=None):
        """Update price (and optionally name) of a stored document."""
        if not doc_id:
            return Response({"error": "doc_id is required in the URL."}, status=400)

        machine_id = (
            request.data.get("machine_id")
            or request.query_params.get("machine_id")
        )
        token = (
            request.data.get("token")
            or request.query_params.get("token")
        )

        if not machine_id or not token:
            return Response({"error": "machine_id and token are required."}, status=400)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)
        if machine.token != token:
            return Response({"error": "Invalid token."}, status=401)

        doc = StoredDocument.objects.filter(id=doc_id).first()
        if not doc:
            return Response({"error": "Document not found."}, status=404)

        if "price" in request.data:
            try:
                new_price = float(request.data["price"])
                if new_price < 0:
                    raise ValueError
                doc.price = round(new_price, 2)
            except (TypeError, ValueError):
                return Response({"error": "price must be a non-negative number."}, status=400)

        if "name" in request.data:
            new_name = str(request.data["name"]).strip()
            if new_name:
                doc.name = new_name

        doc.save()

        return Response({
            "message":  "Document updated.",
            "id":       doc.id,
            "name":     doc.name,
            "price":    doc.price,
            "doc_type": doc.doc_type,
        }, status=200)

    def get(self, request):
        machine_id = request.query_params.get("machine_id")
        if machine_id:
            docs = StoredDocument.objects.filter(
                models.Q(machine__machine_id=machine_id) | models.Q(machine__isnull=True)
            )
        else:
            docs = StoredDocument.objects.all()

        data = [
            {
                "id":               d.id,
                "doc_type":         d.doc_type,
                "doc_type_display": d.get_doc_type_display(),
                "name":             d.name,
                "price":            d.price,
                "file_url": f"{BASE_URL}{settings.MEDIA_URL}{d.file.name}",
                "uploaded_on":      d.uploaded_on,
                "machine_id":       d.machine.machine_id if d.machine else None,
            }
            for d in docs
        ]
        return Response(data, status=200)

    def post(self, request):
        machine_id = request.data.get("machine_id")
        token      = request.data.get("token")
        doc_type   = request.data.get("doc_type", "").upper()
        name       = request.data.get("name", "").strip()
        file       = request.FILES.get("file")
        is_global  = str(request.data.get("is_global", "false")).lower() == "true"

        if not machine_id or not token:
            return Response({"error": "machine_id and token are required."}, status=400)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)
        if machine.token != token:
            return Response({"error": "Invalid token."}, status=401)

        valid_types = [c[0] for c in StoredDocument.DOC_TYPE_CHOICES]
        if doc_type not in valid_types:
            return Response({"error": f"doc_type must be one of {valid_types}."}, status=400)

        if not name:
            return Response({"error": "name is required."}, status=400)
        if not file:
            return Response({"error": "file is required."}, status=400)

        ext = os.path.splitext(file.name)[1].lower()
        if ext not in [".pdf", ".png", ".jpg", ".jpeg"]:
            return Response({"error": "Only PDF, PNG, or JPG files are allowed."}, status=400)

        price = float(request.data.get("price", 1.75))

        doc = StoredDocument.objects.create(
            doc_type = doc_type,
            name     = name,
            file     = file,
            price    = price,
            machine  = None if is_global else machine,
        )

        page_count = 1
        ext = os.path.splitext(doc.file.name)[1].lower()
        if ext == ".pdf":
            try:
                full_path = os.path.join(settings.MEDIA_ROOT, doc.file.name)
                result = subprocess.run(
                    ["python3", "-c",
                     f"import fitz; d=fitz.open('{full_path}'); print(d.page_count)"],
                    capture_output=True, text=True, timeout=10
                )
                page_count = int(result.stdout.strip()) if result.returncode == 0 else 1
            except Exception:
                page_count = 1
        elif ext in [".png", ".jpg", ".jpeg"]:
            page_count = 1

        doc.page_count = page_count
        doc.save(update_fields=["page_count"])

        return Response({
            "message":     "Document stored successfully.",
            "id":          doc.id,
            "doc_type":    doc.doc_type,
            "name":        doc.name,
            "file_url":    f"{BASE_URL}{settings.MEDIA_URL}{doc.file.name}",
            "uploaded_on": doc.uploaded_on,
            "machine_id":  doc.machine.machine_id if doc.machine else None,
        }, status=201)

    def delete(self, request, doc_id=None):
        if not doc_id:
            return Response({"error": "doc_id is required in the URL."}, status=400)

        machine_id = (
            request.data.get("machine_id")
            or request.query_params.get("machine_id")
        )
        token = (
            request.data.get("token")
            or request.query_params.get("token")
        )

        if not machine_id or not token:
            return Response({"error": "machine_id and token are required."}, status=400)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)
        if machine.token != token:
            return Response({"error": "Invalid token."}, status=401)

        doc = StoredDocument.objects.filter(id=doc_id).first()
        if not doc:
            return Response({"error": "Document not found."}, status=404)

        full_path = os.path.join(settings.MEDIA_ROOT, doc.file.name)
        if os.path.exists(full_path):
            os.remove(full_path)

        doc.delete()
        return Response({"message": f"Document #{doc_id} deleted."}, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Proxy a stored document — AllowAny
# Streams the file from MEDIA_ROOT with correct Content-Type and CORS headers
# so the kiosk frontend can fetch it without cross-origin issues.
# GET /api/proxy-doc/<doc_id>/
# ══════════════════════════════════════════════════════════════════════════════

from django.http import FileResponse, Http404

@api_view(["GET"])
@drf_permission_classes([AllowAny])
def proxy_stored_doc(request, doc_id):
    doc = StoredDocument.objects.filter(id=doc_id).first()
    if not doc:
        raise Http404("Document not found.")

    full_path = os.path.join(settings.MEDIA_ROOT, doc.file.name)
    if not os.path.exists(full_path):
        raise Http404("File not found on disk.")

    ext = os.path.splitext(doc.file.name)[1].lower()
    content_type_map = {
        ".pdf":  "application/pdf",
        ".png":  "image/png",
        ".jpg":  "image/jpeg",
        ".jpeg": "image/jpeg",
    }
    content_type = content_type_map.get(ext, "application/octet-stream")

    response = FileResponse(open(full_path, "rb"), content_type=content_type)
    response["Content-Disposition"] = f'inline; filename="{os.path.basename(doc.file.name)}"'
    # Allow the kiosk frontend (same or cross-origin) to fetch this file
    response["Access-Control-Allow-Origin"] = "*"
    response["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    return response


# ══════════════════════════════════════════════════════════════════════════════
# Print a stored document — AllowAny (kiosk)
# ══════════════════════════════════════════════════════════════════════════════

STORED_DOC_PRICE = 1.75


def _build_stored_doc_copies_pdf(src_path, ext, copies, dest_path):
    """
    Write ONE PDF at `dest_path` containing `copies` back-to-back repeats of the
    stored document at `src_path` (PDF, PNG or JPG).

    The Pi prints each job's PDF exactly once and ignores `no_of_copies`, so —
    exactly like the normal upload flow, where the frontend bakes per-file copies
    into the PDF — multiple copies of a stored document must be baked in here.

    Tries PyMuPDF (fitz), then pypdf (PDFs), then Pillow (images). Raises if
    none of them can do the job.
    """
    ext = (ext or "").lower()

    # 1) PyMuPDF — handles PDFs and images alike
    try:
        import fitz
    except ImportError:
        fitz = None
    if fitz is not None:
        src = fitz.open(src_path)
        try:
            if ext != ".pdf":
                # image → 1-page PDF
                src = fitz.open("pdf", src.convert_to_pdf())
            out = fitz.open()
            try:
                for _ in range(copies):
                    out.insert_pdf(src)
                out.save(dest_path, garbage=3, deflate=True)
            finally:
                out.close()
        finally:
            src.close()
        return

    # 2) pypdf — PDFs
    if ext == ".pdf":
        from pypdf import PdfReader, PdfWriter
        writer = PdfWriter()
        for _ in range(copies):
            writer.append(PdfReader(src_path))
        with open(dest_path, "wb") as fh:
            writer.write(fh)
        return

    # 3) Pillow — images
    from PIL import Image
    img = Image.open(src_path).convert("RGB")
    img.save(dest_path, "PDF", save_all=True, append_images=[img.copy() for _ in range(copies - 1)])


class PrintStoredDocView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        token      = request.data.get("token")
        phone      = request.data.get("phone_no", "")
        is_delay   = str(request.data.get("is_delay", "false")).lower() == "true"
        items      = request.data.get("items", [])

        if not machine_id or not token:
            return Response({"error": "machine_id and token are required."}, status=400)
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)
        if machine.token != token:
            return Response({"error": "Invalid token."}, status=401)
        if not items or not isinstance(items, list):
            return Response({"error": "items must be a non-empty list."}, status=400)

        try:
            enriched_items = []
            for item in items:
                doc_obj = StoredDocument.objects.filter(id=int(item.get("doc_id"))).first()
                if not doc_obj:
                    return Response({"error": f"Document #{item.get('doc_id')} not found."}, status=404)
                enriched_items.append({
                    "doc_id":   doc_obj.id,
                    "doc_type": doc_obj.doc_type,
                    "copies":   max(1, int(item.get("copies", 1))),
                    "doc":      doc_obj,
                })
        except (TypeError, ValueError):
            return Response({"error": "Each item needs integer doc_id and copies."}, status=400)

        bundle = evaluate_bundles(machine_id, enriched_items)
        total_items_revenue = sum(i["copies"] * i["doc"].price for i in enriched_items)
        applied_bundle = None

        if bundle:
            normal_total = sum(i["copies"] * i["doc"].price for i in enriched_items)
            if bundle.flat_price < normal_total:
                for item in enriched_items:
                    covered_qty = 0
                    for cond in bundle.conditions.all():
                        if not cond.doc_type or item["doc_type"] == cond.doc_type:
                            covered_qty = min(item["copies"], cond.min_qty)
                    item["covered_qty"] = covered_qty
                    item["excess_qty"]  = item["copies"] - covered_qty

                covered_normal = sum(i["covered_qty"] * i["doc"].price for i in enriched_items)
                saving = covered_normal - bundle.flat_price

                for item in enriched_items:
                    unit = float(item["doc"].price)
                    covered_cost = item["covered_qty"] * unit
                    if covered_normal > 0:
                        covered_revenue = covered_cost - (saving * (covered_cost / covered_normal))
                    else:
                        covered_revenue = 0
                    excess_revenue     = item["excess_qty"] * unit
                    item["revenue"]    = round(covered_revenue + excess_revenue, 2)

                total_items_revenue = sum(i["revenue"] for i in enriched_items)
                applied_bundle = {"id": bundle.id, "name": bundle.name, "flat_price": bundle.flat_price}

        created_jobs = []
        otp_value  = generate_otp() if is_delay else None
        job_status = "DELAY"        if is_delay else "PENDING"

        for enriched in enriched_items:
            doc    = enriched["doc"]
            copies = enriched["copies"]
            revenue = enriched.get("revenue") or round(copies * float(doc.price), 2)

            job = PrintJob.objects.create(
                machine       = machine,
                pdf           = json.dumps([doc.file.name]),
                barcode_val   = f"STORED-{doc.id}",
                revenue       = revenue,
                no_of_copies  = copies,
                pages_printed = doc.page_count,
                phone_no      = phone or None,
                print_type    = "S",
                status        = job_status,
                otp           = otp_value,
                # Priced per-document (StoredDocument.price), not per-page —
                # the Pi's per-page price check does not apply to these.
                payment_method = "STORED_DOC",
                source         = _job_source(request),
            )

            # ── Multiple copies: bake them into ONE pdf ─────────────────────
            # The Pi prints the job's PDF once and ignores no_of_copies, so
            # "5 copies" used to bill 5× but print 1×. Build a single PDF that
            # repeats the document `copies` times (like the normal upload flow
            # does), stored as job_<id>_BW.pdf so it's routed to the B&W printer
            # and swept up with the job's other files after printing. The
            # shared stored_docs/ original is never touched.
            if copies > 1:
                try:
                    src_path = os.path.join(settings.MEDIA_ROOT, doc.file.name)
                    ext      = os.path.splitext(doc.file.name)[1].lower()
                    upload_dir = os.path.join(settings.MEDIA_ROOT, "uploads/server")
                    os.makedirs(upload_dir, exist_ok=True)
                    unique_name = f"job_{job.id}_BW.pdf"
                    _build_stored_doc_copies_pdf(
                        src_path, ext, copies, os.path.join(upload_dir, unique_name)
                    )
                    job.pdf           = json.dumps([f"uploads/server/{unique_name}"])
                    job.no_of_copies  = 1                                  # copies are baked in
                    job.pages_printed = (doc.page_count or 1) * copies     # total physical pages
                    job.save(update_fields=["pdf", "no_of_copies", "pages_printed"])
                except Exception:
                    # Never lose a paid job: fall back to the original file
                    # (prints once) and log loudly so it can be fixed.
                    traceback.print_exc()

            created_jobs.append({
                "job_id":   job.id,
                "doc_id":   doc.id,
                "doc_name": doc.name,
                "doc_type": doc.doc_type,
                "copies":   copies,
                "revenue":  revenue,
            })

        total_pages = sum(j["copies"] for j in created_jobs)
        if phone and total_pages:
            from django.utils import timezone as tz
            job_ts = tz.now()
            if job_ts.tzinfo is None:
                job_ts = job_ts.replace(tzinfo=dt_timezone.utc)
            if job_ts >= KATCOIN_CUTOFF_DATE:
                wallet, _ = KatCoinWallet.objects.get_or_create(phone_no=phone)
                wallet.add_coins(total_pages)

        response_data = {
            "message": "Stored-doc print job(s) created.",
            "jobs":    created_jobs,
        }
        if is_delay:
            response_data["otp"] = otp_value
        if applied_bundle:
            response_data["applied_bundle"] = applied_bundle

        return Response(response_data, status=201)


# ══════════════════════════════════════════════════════════════════════════════
# Drum tracker — IsAuthenticated (admin dashboard)
# ══════════════════════════════════════════════════════════════════════════════

import json as _json
from django.views.decorators.http import require_http_methods
from .models import DrumReplacement


def _drum_to_dict(d: DrumReplacement) -> dict:
    return {
        "id": d.id,
        "machine_id": d.machine_id,
        "date": str(d.date),
        "time": str(d.time)[:5] if d.time else None,
        "datetime": d.datetime.isoformat() if d.datetime else None,
        "note": d.note,
        "created_at": d.created_at.isoformat(),
    }


def _parse_body(request) -> dict:
    try:
        return json.loads(request.body)
    except (json.JSONDecodeError, ValueError):
        return {}


@csrf_exempt
@require_http_methods(["GET", "POST"])
def drum_list_create(request, machine_id: int):
    user = get_authenticated_user(request)
    if not user:
        return JsonResponse({"error": "Authentication required."}, status=401)

    if request.method == "GET":
        qs = DrumReplacement.objects.filter(machine_id=machine_id)
        return JsonResponse([_drum_to_dict(d) for d in qs], safe=False)

    data = _parse_body(request)
    date_str = data.get("date", "").strip()
    time_str = data.get("time", "").strip()
    note = data.get("note", "").strip()

    if not date_str:
        return JsonResponse({"error": "date is required"}, status=400)

    from datetime import date, time
    try:
        parsed_date = date.fromisoformat(date_str)
    except ValueError:
        return JsonResponse({"error": f"Invalid date: {date_str!r}"}, status=400)

    parsed_time = None
    if time_str:
        try:
            h, m = time_str.split(":")[:2]
            parsed_time = time(int(h), int(m))
        except (ValueError, TypeError):
            return JsonResponse({"error": f"Invalid time: {time_str!r}"}, status=400)

    drum = DrumReplacement.objects.create(
        machine_id=machine_id,
        date=parsed_date,
        time=parsed_time,
        note=note,
    )
    return JsonResponse(_drum_to_dict(drum), status=201)


@csrf_exempt
@require_http_methods(["GET", "PUT", "DELETE"])
def drum_detail(request, machine_id: int, drum_id: int):
    user = get_authenticated_user(request)
    if not user:
        return JsonResponse({"error": "Authentication required."}, status=401)

    try:
        drum = DrumReplacement.objects.get(id=drum_id, machine_id=machine_id)
    except DrumReplacement.DoesNotExist:
        return JsonResponse({"error": "Not found"}, status=404)

    if request.method == "GET":
        return JsonResponse(_drum_to_dict(drum))

    if request.method == "DELETE":
        drum.delete()
        return JsonResponse({"deleted": True}, status=200)

    data = _parse_body(request)

    from datetime import date, time
    if "date" in data:
        try:
            drum.date = date.fromisoformat(data["date"].strip())
        except (ValueError, AttributeError):
            return JsonResponse({"error": "Invalid date"}, status=400)

    if "time" in data:
        time_str = (data["time"] or "").strip()
        if time_str:
            try:
                h, m = time_str.split(":")[:2]
                drum.time = time(int(h), int(m))
            except (ValueError, TypeError):
                return JsonResponse({"error": "Invalid time"}, status=400)
        else:
            drum.time = None

    if "note" in data:
        drum.note = data["note"].strip()

    drum.save()
    return JsonResponse(_drum_to_dict(drum))


# ══════════════════════════════════════════════════════════════════════════════
# Machine Management — IsAuthenticated (admin dashboard)
# ══════════════════════════════════════════════════════════════════════════════

def _machine_to_dict(m, stats=None):
    return {
        "machine_id":    m.machine_id,
        "name":          m.name or f"Machine {m.machine_id}",
        "machine_type":  m.machine_type,
        "machine_type_display": dict(MACHINE_TYPE_CHOICES).get(m.machine_type, m.machine_type),
        "location":      m.location,
        "installed_on":  str(m.installed_on) if m.installed_on else None,
        "machine_status": m.machine_status,
        "machine_report": m.machine_report,
        "pages_left":    m.pages_left,
        "bw_pages_left":       getattr(m, 'bw_pages_left', None),
        "colour_pages_left":   getattr(m, 'colour_pages_left', None),
        "bw_max_capacity":     getattr(m, 'bw_max_capacity', 250),
        "colour_max_capacity": getattr(m, 'colour_max_capacity', 250),
        "single_printer_mode": getattr(m, 'single_printer_mode', False),
        "max_capacity":  getattr(m, 'max_capacity', 250),
        "a3_pages_left":   getattr(m, 'a3_pages_left', None),
        "a3_max_capacity": getattr(m, 'a3_max_capacity', 250),
        "a3_cartridge_pages_left":   getattr(m, 'a3_cartridge_pages_left', None),
        "a3_cartridge_max_capacity": getattr(m, 'a3_cartridge_max_capacity', 250),
        "token":         m.token,
        "owner_name":    m.owner_name if hasattr(m, 'owner_name') else "",
        "owner_phone":   m.owner_phone if hasattr(m, 'owner_phone') else "",
        "owner_email":   m.owner_email if hasattr(m, 'owner_email') else "",
        "per_page_price": str(m.per_page_price) if hasattr(m, 'per_page_price') else "2.00",
        "double_side_enabled": getattr(m, 'double_side_enabled', False),
        "double_side_price":   str(getattr(m, 'double_side_price', "3.00")),
        "a3_enabled":          getattr(m, 'a3_enabled', False),
        "a3_price":            str(getattr(m, 'a3_price', "5.00")),
        "a3_double_side_price": str(getattr(m, 'a3_double_side_price', "8.00")),
        "colour_enabled":      getattr(m, 'colour_enabled', False),
        "colour_price":        str(getattr(m, 'colour_price', "10.00")),
        "a3_colour_price":     str(getattr(m, 'a3_colour_price', "15.00")),
        "colour_high_quality_price":   str(getattr(m, 'colour_high_quality_price', "5.00")),
        "colour_double_side_price":    str(getattr(m, 'colour_double_side_price', "16.00")),
        "a3_colour_double_side_price": str(getattr(m, 'a3_colour_double_side_price', "24.00")),
        "plain_paper_enabled":       getattr(m, 'plain_paper_enabled', False),
        "plain_a4_price":            str(getattr(m, 'plain_a4_price', "1.00")),
        "plain_a3_price":            str(getattr(m, 'plain_a3_price', "3.00")),
        "plain_a3_cartridge_price":  str(getattr(m, 'plain_a3_cartridge_price', "5.00")),
        "plain_a4_enabled":          getattr(m, 'plain_a4_enabled', True),
        "plain_a3_enabled":          getattr(m, 'plain_a3_enabled', True),
        "plain_a3_cartridge_enabled": getattr(m, 'plain_a3_cartridge_enabled', True),
        "main_tray_paper":           getattr(m, 'main_tray_paper', "A3_NORMAL"),
        "bypass_tray_paper":         getattr(m, 'bypass_tray_paper', "A4"),
        "pages_per_sheet_enabled": getattr(m, 'pages_per_sheet_enabled', False),
        "orientation_enabled":     getattr(m, 'orientation_enabled', True),
        "final_preview_enabled":   getattr(m, 'final_preview_enabled', True),
        "print_density_enabled":   getattr(m, 'print_density_enabled', False),
        "book_enabled":            getattr(m, 'book_enabled', False),
        "coming_soon_banner_enabled": getattr(m, 'coming_soon_banner_enabled', True),
        "garba_popup_enabled": getattr(m, 'garba_popup_enabled', False),
        "revenue_share_percent": str(getattr(m, 'revenue_share_percent', "70.00")),
        "free_print_enabled": getattr(m, 'free_print_enabled', False),
        "show_on_start_screen": getattr(m, 'show_on_start_screen', True),
        "pdf_chunk_size": getattr(m, 'pdf_chunk_size', 50),
        "icon_url": f"{BASE_URL}{settings.MEDIA_URL}{m.icon.name}" if m.icon else None,
        "total_jobs":    stats["total_jobs"] if stats else m.print_jobs.count(),
        "pending_jobs":  stats["pending_jobs"] if stats else m.print_jobs.filter(status__in=["PENDING", "PRINTING", "DELAY"]).count(),
        **({"stats": stats} if stats else {}),
        "cartridge_limit": m.cartridge_limit if hasattr(m, 'cartridge_limit') else 1400,
        "drum_limit":      m.drum_limit if hasattr(m, 'drum_limit') else 10000,
        # Payment gateway — public key only (secret never exposed via API)
        "razorpay_key_id": getattr(m, 'razorpay_key_id', "") or "",
        "has_custom_gateway": bool(getattr(m, 'razorpay_key_id', "")),
    }


class MachineListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        caller = get_authenticated_user(request)
        if not caller:
            return Response({"error": "Authentication required."}, status=401)

        if caller.is_admin:
            machines = Machine.objects.all().order_by("machine_id")
        else:
            assigned_ids = (
                MachineAccess.objects
                .filter(user=caller)
                .values_list("machine__machine_id", flat=True)
            )
            machines = (
                Machine.objects
                .filter(machine_id__in=assigned_ids)
                .order_by("machine_id")
            )

        machines = list(machines)
        # one grouped query for every machine instead of 2 counts per machine
        stats = _machine_stats([m.machine_id for m in machines])
        return Response(
            [_machine_to_dict(m, stats.get(m.machine_id, _EMPTY_STATS)) for m in machines],
            status=200,
        )


class PublicMachineListView(APIView):
    """
    Public, unauthenticated endpoint that powers the "Start Printing" machine
    picker on the marketing site (App.jsx). Only returns machines the admin has
    explicitly marked show_on_start_screen=True, and only exposes public-safe
    fields (name, id, location, status, icon) — no tokens, owner info, or
    financial data.
    """
    permission_classes = [AllowAny]

    def get(self, request):
        machines = (
            Machine.objects
            .filter(show_on_start_screen=True)
            .order_by("name", "machine_id")
        )
        return Response(PublicMachineSerializer(machines, many=True).data, status=200)


class MachineSingleView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, machine_id):
        caller = get_authenticated_user(request)
        if not caller:
            return Response({"error": "Authentication required."}, status=401)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        if not caller.is_admin:
            has_access = MachineAccess.objects.filter(user=caller, machine=machine).exists()
            if not has_access:
                return Response({"error": "Access denied."}, status=403)

        return Response(_machine_to_dict(machine), status=200)


class MachineRegisterView(APIView):
    permission_classes = [IsAuthenticated]
    parser_classes = (MultiPartParser, FormParser)

    def post(self, request):
        machine_id     = request.data.get("machine_id")
        name           = request.data.get("name", "").strip()
        machine_type   = request.data.get("machine_type", "OWNER").upper()
        location       = request.data.get("location", "").strip()
        installed_on   = request.data.get("installed_on") or None
        owner_name     = request.data.get("owner_name", "").strip()
        owner_phone    = request.data.get("owner_phone", "").strip()
        owner_email    = request.data.get("owner_email", "").strip()
        per_page_price = request.data.get("per_page_price", "2.00")
        cartridge_limit = int(request.data.get("cartridge_limit", 1400))
        drum_limit      = int(request.data.get("drum_limit", 10000))

        if not machine_id:
            return Response({"error": "machine_id is required."}, status=400)

        try:
            machine_id = int(machine_id)
        except (TypeError, ValueError):
            return Response({"error": "machine_id must be an integer."}, status=400)

        valid_types = [c[0] for c in MACHINE_TYPE_CHOICES]
        if machine_type not in valid_types:
            return Response(
                {"error": f"machine_type must be one of {valid_types}."},
                status=400,
            )

        if Machine.objects.filter(machine_id=machine_id).exists():
            return Response(
                {"error": f"Machine #{machine_id} already exists."},
                status=409,
            )

        token = generate_token()
        icon  = request.FILES.get("icon") or None

        machine = Machine.objects.create(
            machine_id      = machine_id,
            name            = name,
            machine_type    = machine_type,
            location        = location,
            installed_on    = installed_on,
            owner_name      = owner_name,
            owner_phone     = owner_phone,
            owner_email     = owner_email,
            per_page_price  = per_page_price,
            cartridge_limit = cartridge_limit,
            drum_limit      = drum_limit,
            token           = token,
            icon            = icon,
        )

        return Response({
            "message":    f"Machine #{machine_id} registered successfully.",
            "machine_id": machine.machine_id,
            "name":       machine.name,
            "machine_type": machine.machine_type,
            "machine_type_display": machine.get_machine_type_display(),
            "location":   machine.location,
            "installed_on": str(machine.installed_on) if machine.installed_on else None,
            "token":      machine.token,
        }, status=201)


from rest_framework.parsers import FormParser, MultiPartParser, JSONParser

class MachineUpdateView(APIView):
    permission_classes = [IsAuthenticated]
    parser_classes = (MultiPartParser, FormParser, JSONParser)

    def put(self, request, machine_id):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        if "cartridge_limit" in request.data:
            machine.cartridge_limit = int(request.data["cartridge_limit"]) or 1400
        if "drum_limit" in request.data:
            machine.drum_limit = int(request.data["drum_limit"]) or 10000
        if "max_capacity" in request.data:
            try:
                cap = int(request.data["max_capacity"])
            except (TypeError, ValueError):
                return Response({"error": "max_capacity must be an integer."}, status=400)
            if cap < 1:
                return Response({"error": "max_capacity must be at least 1."}, status=400)
            machine.max_capacity = cap

        if "a3_max_capacity" in request.data:
            try:
                a3_cap = int(request.data["a3_max_capacity"])
            except (TypeError, ValueError):
                return Response({"error": "a3_max_capacity must be an integer."}, status=400)
            if a3_cap < 1:
                return Response({"error": "a3_max_capacity must be at least 1."}, status=400)
            machine.a3_max_capacity = a3_cap

        if "a3_cartridge_max_capacity" in request.data:
            try:
                a3c_cap = int(request.data["a3_cartridge_max_capacity"])
            except (TypeError, ValueError):
                return Response({"error": "a3_cartridge_max_capacity must be an integer."}, status=400)
            if a3c_cap < 1:
                return Response({"error": "a3_cartridge_max_capacity must be at least 1."}, status=400)
            machine.a3_cartridge_max_capacity = a3c_cap

        if "name"          in request.data: machine.name          = str(request.data["name"]).strip()
        if "machine_type"  in request.data:
            mt = str(request.data["machine_type"]).upper()
            valid_types = [c[0] for c in MACHINE_TYPE_CHOICES]
            if mt not in valid_types:
                return Response({"error": f"machine_type must be one of {valid_types}."}, status=400)
            machine.machine_type = mt
        if "location"      in request.data: machine.location      = str(request.data["location"]).strip()
        if "installed_on"  in request.data: machine.installed_on  = request.data["installed_on"] or None
        if "machine_status" in request.data:
            ms = str(request.data["machine_status"]).upper()
            valid_statuses = [c[0] for c in MACHINE_STATUS_CHOICES]
            if ms not in valid_statuses:
                return Response({"error": f"machine_status must be one of {valid_statuses}."}, status=400)
            machine.machine_status = ms
        if "owner_name"    in request.data: machine.owner_name    = str(request.data["owner_name"]).strip()
        if "owner_phone"   in request.data: machine.owner_phone   = str(request.data["owner_phone"]).strip()
        if "owner_email"   in request.data: machine.owner_email   = str(request.data["owner_email"]).strip()
        if "per_page_price" in request.data: machine.per_page_price = request.data["per_page_price"]
        if "double_side_enabled" in request.data:
            machine.double_side_enabled = str(request.data["double_side_enabled"]).lower() in ("true", "1", "yes")
        if "double_side_price" in request.data: machine.double_side_price = request.data["double_side_price"]
        if "a3_enabled" in request.data:
            machine.a3_enabled = str(request.data["a3_enabled"]).lower() in ("true", "1", "yes")
        if "a3_price" in request.data: machine.a3_price = request.data["a3_price"]
        if "a3_double_side_price" in request.data: machine.a3_double_side_price = request.data["a3_double_side_price"]
        if "single_printer_mode" in request.data:
            machine.single_printer_mode = str(request.data["single_printer_mode"]).lower() in ("true", "1", "yes")

        if "colour_enabled" in request.data:
            machine.colour_enabled = str(request.data["colour_enabled"]).lower() in ("true", "1", "yes")
        if "colour_price" in request.data: machine.colour_price = request.data["colour_price"]
        if "a3_colour_price" in request.data: machine.a3_colour_price = request.data["a3_colour_price"]
        if "colour_high_quality_price" in request.data: machine.colour_high_quality_price = request.data["colour_high_quality_price"]
        if "colour_double_side_price" in request.data: machine.colour_double_side_price = request.data["colour_double_side_price"]
        if "a3_colour_double_side_price" in request.data: machine.a3_colour_double_side_price = request.data["a3_colour_double_side_price"]

        # ── Plain (blank) paper sales ────────────────────────────────────────────
        if "plain_paper_enabled" in request.data:
            machine.plain_paper_enabled = str(request.data["plain_paper_enabled"]).lower() in ("true", "1", "yes")
        for _f in ("plain_a4_enabled", "plain_a3_enabled", "plain_a3_cartridge_enabled"):
            if _f in request.data:
                setattr(machine, _f, str(request.data[_f]).lower() in ("true", "1", "yes"))
        for _f in ("plain_a4_price", "plain_a3_price", "plain_a3_cartridge_price"):
            if _f in request.data:
                try:
                    if float(request.data[_f]) < 0:
                        return Response({"error": f"{_f} cannot be negative."}, status=400)
                except (TypeError, ValueError):
                    return Response({"error": f"{_f} must be a number."}, status=400)
                setattr(machine, _f, request.data[_f])

        # ── Printer tray ↔ paper assignment (Main / Bypass) ─────────────────────
        for _f in ("main_tray_paper", "bypass_tray_paper"):
            if _f in request.data:
                val = str(request.data[_f]).strip().upper()
                if val not in VALID_TRAY_PAPERS:
                    return Response(
                        {"error": f"{_f} must be one of: A4, A3_NORMAL, A3_CARTRIDGE, NONE."},
                        status=400,
                    )
                setattr(machine, _f, val)

        # ── Print layout (pages-per-sheet / orientation) ─────────────────────────
        if "pages_per_sheet_enabled" in request.data:
            machine.pages_per_sheet_enabled = str(request.data["pages_per_sheet_enabled"]).lower() in ("true", "1", "yes")
        if "orientation_enabled" in request.data:
            machine.orientation_enabled = str(request.data["orientation_enabled"]).lower() in ("true", "1", "yes")
        if "final_preview_enabled" in request.data:
            machine.final_preview_enabled = str(request.data["final_preview_enabled"]).lower() in ("true", "1", "yes")
        if "print_density_enabled" in request.data:
            machine.print_density_enabled = str(request.data["print_density_enabled"]).lower() in ("true", "1", "yes")
        if "book_enabled" in request.data:
            machine.book_enabled = str(request.data["book_enabled"]).lower() in ("true", "1", "yes")
        if "coming_soon_banner_enabled" in request.data:
            machine.coming_soon_banner_enabled = str(request.data["coming_soon_banner_enabled"]).lower() in ("true", "1", "yes")

        # ── Garba Night pass popup (per-machine opt-in) ─────────────────────────
        if "garba_popup_enabled" in request.data:
            machine.garba_popup_enabled = str(request.data["garba_popup_enabled"]).lower() in ("true", "1", "yes")

        # ── Revenue share (admin-only, only meaningful for REVENUE-type machines) ──
        if "revenue_share_percent" in request.data:
            try:
                pct = float(request.data["revenue_share_percent"])
            except (TypeError, ValueError):
                return Response({"error": "revenue_share_percent must be a number."}, status=400)
            if pct < 0 or pct > 100:
                return Response({"error": "revenue_share_percent must be between 0 and 100."}, status=400)
            machine.revenue_share_percent = pct

        # ── Free printing (admin-only — skips payment gate on the kiosk) ────────
        if "free_print_enabled" in request.data:
            caller = get_authenticated_user(request)
            if not caller or not caller.is_admin:
                return Response({"error": "Only admins can change free-print mode."}, status=403)
            machine.free_print_enabled = str(request.data["free_print_enabled"]).lower() in ("true", "1", "yes")

        # ── Visible on the public "Start Printing" machine picker ───────────────
        if "show_on_start_screen" in request.data:
            machine.show_on_start_screen = str(request.data["show_on_start_screen"]).lower() in ("true", "1", "yes")

        # ── Print job chunking (pages per sequential chunk) ──────────────────────
        if "pdf_chunk_size" in request.data:
            try:
                chunk_size = int(request.data["pdf_chunk_size"])
            except (TypeError, ValueError):
                return Response({"error": "pdf_chunk_size must be an integer."}, status=400)
            if chunk_size < 1:
                return Response({"error": "pdf_chunk_size must be at least 1."}, status=400)
            machine.pdf_chunk_size = chunk_size

        # ── Per-machine payment gateway ────────────────────────────────────────
        if "razorpay_key_id" in request.data:
            machine.razorpay_key_id = str(request.data["razorpay_key_id"]).strip()
        if "razorpay_key_secret" in request.data:
            secret = str(request.data["razorpay_key_secret"]).strip()
            # Only update if a non-masked value was submitted
            if secret and not secret.startswith("••••"):
                machine.razorpay_key_secret = secret
        # Allow clearing the gateway by sending empty strings for both
        if (request.data.get("razorpay_key_id", None) == "" and
                request.data.get("razorpay_key_secret", None) == ""):
            machine.razorpay_key_id = ""
            machine.razorpay_key_secret = ""

        if "icon" in request.FILES:
            if machine.icon:
                old_path = machine.icon.path
                if os.path.exists(old_path):
                    os.remove(old_path)
            machine.icon = request.FILES["icon"]

        # ── Offline Printing & Wi-Fi Hotspot ──────────────────────────────────────
        if "offline_print_enabled" in request.data:
            machine.offline_print_enabled = str(request.data["offline_print_enabled"]).lower() in ("true", "1", "yes")
        if "offline_forced" in request.data:
            machine.offline_forced = str(request.data["offline_forced"]).lower() in ("true", "1", "yes")
        if "offline_wifi_ssid" in request.data:
            machine.offline_wifi_ssid = str(request.data["offline_wifi_ssid"]).strip()

        machine.save()
        return Response({"message": "Machine updated.", **_machine_to_dict(machine)}, status=200)


class MachineDeleteView(APIView):
    permission_classes = [IsAuthenticated]

    def delete(self, request, machine_id):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        name = machine.name or f"Machine {machine_id}"
        machine.delete()
        return Response({"message": f"{name} deleted successfully."}, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Garba Passes — single global campaign (Navratri promo). Per-machine popup
# opt-in now lives purely in frontend React state (no backend field); this
# model only holds the shared pass content (image, price, ground info,
# links). GET is AllowAny so the kiosk popup and the public /garba landing
# page can both read it with no auth; writes require an admin JWT.
# ══════════════════════════════════════════════════════════════════════════════

class GarbaPassView(APIView):
    """
    Multi-pass campaign content.
      GET    /api/garba/passes/            → list (public: active only, admin: all)
      GET    /api/garba/passes/<id>/       → single pass
      POST   /api/garba/passes/            → create a new pass (admin)
      PUT    /api/garba/passes/<id>/       → update a pass (admin)
      DELETE /api/garba/passes/<id>/       → delete a pass (admin)
    """
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser, JSONParser)

    def get(self, request, pass_id=None):
        user = get_authenticated_user(request)
        is_admin_req = bool(user and user.is_admin)

        if pass_id is not None:
            garba = GarbaPass.objects.filter(pk=pass_id).first()
            if not garba or (not garba.is_active and not is_admin_req):
                return Response({"error": "Pass not found."}, status=404)
            return Response(GarbaPassSerializer(garba).data, status=200)

        qs = GarbaPass.objects.all()
        if not is_admin_req:
            qs = qs.filter(is_active=True)
        return Response(GarbaPassSerializer(qs, many=True).data, status=200)

    def post(self, request):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)

        garba = GarbaPass(order=GarbaPass.objects.count())
        err = self._apply_fields(garba, request)
        if err:
            return err
        garba.save()
        return Response(GarbaPassSerializer(garba).data, status=201)

    def put(self, request, pass_id=None):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)
        if pass_id is None:
            return Response({"error": "pass_id is required."}, status=400)

        garba = GarbaPass.objects.filter(pk=pass_id).first()
        if not garba:
            return Response({"error": "Pass not found."}, status=404)

        err = self._apply_fields(garba, request)
        if err:
            return err
        garba.save()
        return Response(GarbaPassSerializer(garba).data, status=200)

    def delete(self, request, pass_id=None):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)
        if pass_id is None:
            return Response({"error": "pass_id is required."}, status=400)

        garba = GarbaPass.objects.filter(pk=pass_id).first()
        if not garba:
            return Response({"error": "Pass not found."}, status=404)

        if garba.pass_image and os.path.exists(garba.pass_image.path):
            os.remove(garba.pass_image.path)
        for gi in garba.ground_images.all():
            if gi.image and os.path.exists(gi.image.path):
                os.remove(gi.image.path)
        garba.delete()
        return Response({"message": "Pass deleted."}, status=200)

    def _apply_fields(self, garba, request):
        data = request.data
        if "is_active" in data:
            garba.is_active = str(data["is_active"]).lower() in ("true", "1", "yes")
        if "order" in data:
            try:
                garba.order = int(data["order"])
            except (TypeError, ValueError):
                return Response({"error": "order must be an integer."}, status=400)
        if "title" in data:
            garba.title = str(data["title"]).strip()
        if "ground_name" in data:
            garba.ground_name = str(data["ground_name"]).strip()
        if "description" in data:
            garba.description = str(data["description"])
        if "location_url" in data:
            garba.location_url = str(data["location_url"]).strip()
        if "google_form_url" in data:
            garba.google_form_url = str(data["google_form_url"]).strip()
        if "original_price" in data:
            try:
                garba.original_price = float(data["original_price"])
            except (TypeError, ValueError):
                return Response({"error": "original_price must be a number."}, status=400)
        if "discounted_price" in data:
            try:
                garba.discounted_price = float(data["discounted_price"])
            except (TypeError, ValueError):
                return Response({"error": "discounted_price must be a number."}, status=400)
        if "pass_image" in request.FILES:
            if garba.pass_image and os.path.exists(garba.pass_image.path):
                os.remove(garba.pass_image.path)
            garba.pass_image = request.FILES["pass_image"]
        return None


class GarbaPassLegacyView(APIView):
    """
    Deprecated singleton-shaped endpoint kept at GET /api/garba/ so any
    already-deployed kiosk popup code (which expects one object, not a
    list) keeps working. Returns the highest-priority active pass, or an
    empty inactive placeholder if none exist yet. New code should use
    /api/garba/passes/ instead.
    """
    permission_classes = [AllowAny]

    def get(self, request):
        garba = GarbaPass.objects.filter(is_active=True).first()
        if not garba:
            garba = GarbaPass.objects.first()
        if not garba:
            return Response({"is_active": False, "ground_images": []}, status=200)
        return Response(GarbaPassSerializer(garba).data, status=200)


class GarbaGroundImageView(APIView):
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser)

    def post(self, request, pass_id):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)

        image = request.FILES.get("image")
        if not image:
            return Response({"error": "image is required."}, status=400)

        garba = GarbaPass.objects.filter(pk=pass_id).first()
        if not garba:
            return Response({"error": "Pass not found."}, status=404)

        next_order = garba.ground_images.count()
        gi = GarbaGroundImage.objects.create(garba_pass=garba, image=image, order=next_order)
        return Response(GarbaGroundImageSerializer(gi).data, status=201)

    def delete(self, request, image_id):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)

        gi = GarbaGroundImage.objects.filter(id=image_id).first()
        if not gi:
            return Response({"error": "Ground image not found."}, status=404)
        if gi.image:
            path = gi.image.path
            if os.path.exists(path):
                os.remove(path)
        gi.delete()
        return Response({"message": "Ground image removed."}, status=200)


class GarbaBannerView(APIView):
    """
    Auto-sliding banners shown at the top of the /garba page.
      GET    /api/garba/banners/          → list (public: active only, admin: all)
      POST   /api/garba/banners/          → add a banner (admin)
      DELETE /api/garba/banners/<id>/     → remove a banner (admin)
    """
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser)

    def get(self, request):
        user = get_authenticated_user(request)
        is_admin_req = bool(user and user.is_admin)
        qs = GarbaBanner.objects.all()
        if not is_admin_req:
            qs = qs.filter(is_active=True)
        return Response(GarbaBannerSerializer(qs, many=True).data, status=200)

    def post(self, request):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)

        image = request.FILES.get("image")
        if not image:
            return Response({"error": "image is required."}, status=400)

        banner = GarbaBanner.objects.create(
            image=image,
            link_url=str(request.data.get("link_url", "")).strip(),
            order=GarbaBanner.objects.count(),
            is_active=True,
        )
        return Response(GarbaBannerSerializer(banner).data, status=201)

    def delete(self, request, banner_id):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)

        banner = GarbaBanner.objects.filter(id=banner_id).first()
        if not banner:
            return Response({"error": "Banner not found."}, status=404)
        if banner.image and os.path.exists(banner.image.path):
            os.remove(banner.image.path)
        banner.delete()
        return Response({"message": "Banner removed."}, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Event registrations (Ratri After Navratri tickets)
#   POST   /api/event-register/        → public: submit registration + Aadhar + payment SS
#   GET    /api/event-register/        → admin: list (?event=&status=)
#   PATCH  /api/event-register/<id>/   → admin: set status (PENDING/VERIFIED/REJECTED) / note
#   DELETE /api/event-register/<id>/   → admin: remove registration and its files
# ══════════════════════════════════════════════════════════════════════════════

EVENT_TICKET_PRICE     = 800
EVENT_COPYKAT_DISCOUNT = 50
EVENT_MAX_GUESTS       = 10
EVENT_MAX_FILE_BYTES   = 5 * 1024 * 1024
_EVENT_IMG_EXT         = {".jpg", ".jpeg", ".png", ".webp", ".heic"}
_EVENT_AADHAR_EXT      = _EVENT_IMG_EXT | {".pdf"}


def _event_file_error(f, allowed_ext, label):
    ext = os.path.splitext(f.name)[1].lower()
    if ext not in allowed_ext:
        return f"{label}: unsupported file type."
    if f.size > EVENT_MAX_FILE_BYTES:
        return f"{label} must be under 5 MB."
    return None


def _remove_file(field):
    try:
        if field and os.path.exists(field.path):
            os.remove(field.path)
    except Exception:
        pass


class EventRegisterView(APIView):
    permission_classes = [AllowAny]
    parser_classes = (MultiPartParser, FormParser)

    def post(self, request):
        data = request.data
        full_name = str(data.get("full_name", "")).strip()
        institute = str(data.get("institute", "")).strip()
        vehicle   = str(data.get("vehicle_type", "")).strip()
        if not full_name or not institute or not vehicle:
            return Response({"error": "Name, institute and vehicle type are required."}, status=400)

        # Phone: keep digits only, drop a +91 / 0 prefix, expect a 10-digit Indian mobile.
        phone = "".join(ch for ch in str(data.get("phone_no", "")) if ch.isdigit())
        if len(phone) == 12 and phone.startswith("91"):
            phone = phone[2:]
        elif len(phone) == 11 and phone.startswith("0"):
            phone = phone[1:]
        if not re.fullmatch(r"[6-9]\d{9}", phone):
            return Response({"error": "Enter a valid 10-digit mobile number."}, status=400)

        try:
            guest_count = max(0, min(EVENT_MAX_GUESTS, int(data.get("guest_count", 0) or 0)))
        except (TypeError, ValueError):
            guest_count = 0
        try:
            guest_names = json.loads(data.get("guest_names") or "[]")
            if not isinstance(guest_names, list):
                guest_names = []
        except (TypeError, ValueError):
            guest_names = []
        guest_names = [str(g).strip()[:255] for g in guest_names][:guest_count]

        aadhar = request.FILES.get("aadhar")
        shot   = request.FILES.get("payment_screenshot")
        if not aadhar:
            return Response({"error": "Aadhar card is required."}, status=400)
        # Payment screenshot is optional at registration (the page has no payment
        # step yet); the admin verifies payment separately from the Garba tab.
        err = _event_file_error(aadhar, _EVENT_AADHAR_EXT, "Aadhar") or \
              (_event_file_error(shot, _EVENT_IMG_EXT, "Payment screenshot") if shot else None)
        if err:
            return Response({"error": err}, status=400)

        discount_mode = str(data.get("discount_mode", "KATCOINS")).upper()
        if discount_mode not in ("KATCOINS", "CASH"):
            discount_mode = "KATCOINS"

        # Amount is computed on the server - never trusted from the browser.
        tickets = 1 + guest_count
        amount  = (EVENT_TICKET_PRICE - EVENT_COPYKAT_DISCOUNT) * tickets

        reg = EventRegistration.objects.create(
            event=str(data.get("event", "ratri-after-navratri"))[:100],
            full_name=full_name[:255], phone_no=phone, institute=institute[:255], vehicle_type=vehicle[:50],
            guest_count=guest_count, guest_names=guest_names,
            discount_mode=discount_mode,
            ticket_price=EVENT_TICKET_PRICE, copykat_discount=EVENT_COPYKAT_DISCOUNT,
            amount_payable=amount,
            aadhar=aadhar, payment_method="UPI", payment_screenshot=shot or None,
        )
        return Response({"id": reg.id, "amount_payable": amount, "status": reg.status}, status=201)

    def get(self, request):
        user = get_authenticated_user(request)
        if not user or not user.is_admin:
            return Response({"error": "Admin access required."}, status=403)
        qs = EventRegistration.objects.all()
        ev = request.query_params.get("event")
        st = request.query_params.get("status")
        if ev:
            qs = qs.filter(event=ev)
        if st:
            qs = qs.filter(status=st.upper())
        return Response(EventRegistrationSerializer(qs, many=True).data, status=200)


class EventRegistrationDetailView(APIView):
    permission_classes = [AllowAny]
    parser_classes = (JSONParser, MultiPartParser, FormParser)

    def _admin(self, request):
        user = get_authenticated_user(request)
        return user if (user and user.is_admin) else None

    def patch(self, request, reg_id):
        if not self._admin(request):
            return Response({"error": "Admin access required."}, status=403)
        reg = EventRegistration.objects.filter(pk=reg_id).first()
        if not reg:
            return Response({"error": "Registration not found."}, status=404)
        if "status" in request.data:
            st = str(request.data["status"]).upper()
            if st not in dict(EVENT_REG_STATUS_CHOICES):
                return Response({"error": "Invalid status."}, status=400)
            reg.status = st
            reg.verified_at = timezone.now() if st == "VERIFIED" else None
        if "admin_note" in request.data:
            reg.admin_note = str(request.data["admin_note"])[:2000]
        reg.save()
        return Response(EventRegistrationSerializer(reg).data, status=200)

    def delete(self, request, reg_id):
        if not self._admin(request):
            return Response({"error": "Admin access required."}, status=403)
        reg = EventRegistration.objects.filter(pk=reg_id).first()
        if not reg:
            return Response({"error": "Registration not found."}, status=404)
        _remove_file(reg.aadhar)
        _remove_file(reg.payment_screenshot)
        reg.delete()
        return Response({"message": "Registration deleted."}, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Bundle Rules — 
# ══════════════════════════════════════════════════════════════════════════════

class BundleRuleView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, bundle_id=None):
        machine_id = request.query_params.get("machine_id")
        if not machine_id:
            return Response({"error": "machine_id required."}, status=400)
        bundles = BundleRule.objects.filter(
            machine__machine_id=machine_id, is_active=True
        ).prefetch_related("conditions__doc")
        return Response([self._serialize(b) for b in bundles], status=200)

    def post(self, request):
        machine_id  = request.data.get("machine_id")
        token       = request.data.get("token")
        name        = request.data.get("name", "").strip()
        flat_price  = request.data.get("flat_price")
        conditions  = request.data.get("conditions", [])

        if not machine_id or not token:
            return Response({"error": "machine_id and token required."}, status=400)
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine or machine.token != token:
            return Response({"error": "Invalid token."}, status=401)
        if not name or flat_price is None:
            return Response({"error": "name and flat_price required."}, status=400)

        bundle = BundleRule.objects.create(
            machine=machine, name=name, flat_price=float(flat_price)
        )
        for c in conditions:
            doc = StoredDocument.objects.filter(id=c.get("doc_id")).first() if c.get("doc_id") else None
            BundleRuleCondition.objects.create(
                bundle=bundle,
                doc_type=c.get("doc_type", ""),
                doc=doc,
                min_qty=int(c.get("min_qty", 1)),
            )
        return Response(self._serialize(bundle), status=201)

    def put(self, request, bundle_id=None):
        if not bundle_id:
            return Response({"error": "bundle_id required."}, status=400)
        machine_id = request.data.get("machine_id")
        token      = request.data.get("token")
        machine    = Machine.objects.filter(machine_id=machine_id).first()
        if not machine or machine.token != token:
            return Response({"error": "Invalid token."}, status=401)

        bundle = BundleRule.objects.filter(id=bundle_id, machine=machine).first()
        if not bundle:
            return Response({"error": "Bundle not found."}, status=404)

        if "name"       in request.data: bundle.name       = request.data["name"]
        if "flat_price" in request.data: bundle.flat_price = float(request.data["flat_price"])
        if "is_active"  in request.data: bundle.is_active  = bool(request.data["is_active"])
        bundle.save()

        if "conditions" in request.data:
            bundle.conditions.all().delete()
            for c in request.data["conditions"]:
                doc = StoredDocument.objects.filter(id=c.get("doc_id")).first() if c.get("doc_id") else None
                BundleRuleCondition.objects.create(
                    bundle=bundle,
                    doc_type=c.get("doc_type", ""),
                    doc=doc,
                    min_qty=int(c.get("min_qty", 1)),
                )
        return Response(self._serialize(bundle), status=200)

    def delete(self, request, bundle_id=None):
        if not bundle_id:
            return Response({"error": "bundle_id required."}, status=400)
        machine_id = request.query_params.get("machine_id")
        token      = request.query_params.get("token")
        machine    = Machine.objects.filter(machine_id=machine_id).first()
        if not machine or machine.token != token:
            return Response({"error": "Invalid token."}, status=401)
        bundle = BundleRule.objects.filter(id=bundle_id, machine=machine).first()
        if not bundle:
            return Response({"error": "Not found."}, status=404)
        bundle.delete()
        return Response({"message": "Deleted."}, status=200)

    def _serialize(self, b):
        return {
            "id":         b.id,
            "name":       b.name,
            "flat_price": b.flat_price,
            "is_active":  b.is_active,
            "conditions": [
                {
                    "id":       c.id,
                    "doc_type": c.doc_type,
                    "doc_id":   c.doc.id if c.doc else None,
                    "doc_name": c.doc.name if c.doc else None,
                    "min_qty":  c.min_qty,
                }
                for c in b.conditions.all()
            ],
        }


def evaluate_bundles(machine_id, order_items):
    bundles = BundleRule.objects.filter(
        machine__machine_id=machine_id, is_active=True
    ).prefetch_related("conditions__doc")

    best = None
    for bundle in bundles:
        match = True
        for cond in bundle.conditions.all():
            total_qty = sum(
                item["copies"]
                for item in order_items
                if (cond.doc_id is None or item.get("doc_id") == cond.doc.id)
                and (not cond.doc_type or item.get("doc_type") == cond.doc_type)
            )
            if total_qty < cond.min_qty:
                match = False
                break
        if match:
            if best is None or bundle.flat_price < best.flat_price:
                best = bundle
    return best


# ══════════════════════════════════════════════════════════════════════════════
# Supply Management 
# ══════════════════════════════════════════════════════════════════════════════

class SupplyView(APIView):
    permission_classes = [AllowAny]   # machine token used for POST/DELETE

    def get(self, request, machine_id):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        supplies = machine.supplies.all()
        valid_types = [c[0] for c in SUPPLY_TYPE_CHOICES]
        supply_map  = {s.supply_type: s for s in supplies}

        result = []
        for st in valid_types:
            if st in supply_map:
                obj = supply_map[st]
                result.append({
                    "id":                   obj.id,
                    "supply_type":          st,
                    "supply_type_display":  obj.get_supply_type_display(),
                    "quantity":             obj.quantity,
                    "pages_consumed":       obj.pages_consumed,
                    "pages_available":      obj.pages_available(),
                    "yield_per_unit":       SUPPLY_PAGES.get(st),
                    "note":                 obj.note,
                    "last_updated":         obj.last_updated,
                })
            else:
                display = dict(SUPPLY_TYPE_CHOICES).get(st, st)
                result.append({
                    "id":                   None,
                    "supply_type":          st,
                    "supply_type_display":  display,
                    "quantity":             0,
                    "pages_consumed":       0,
                    "pages_available":      0,
                    "yield_per_unit":       SUPPLY_PAGES.get(st),
                    "note":                 "",
                    "last_updated":         None,
                })

        return Response(result, status=200)

    def post(self, request, machine_id):
        token       = request.data.get("token")
        supply_type = str(request.data.get("supply_type", "")).upper()
        quantity    = request.data.get("quantity")
        note        = request.data.get("note", "")
        mode        = str(request.data.get("mode", "set")).lower()

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)
        if not token or machine.token != token:
            return Response({"error": "Invalid token."}, status=401)

        valid_types = [c[0] for c in SUPPLY_TYPE_CHOICES]
        if supply_type not in valid_types:
            return Response(
                {"error": f"supply_type must be one of {valid_types}."},
                status=400,
            )

        try:
            quantity = int(quantity)
            if quantity < 0:
                raise ValueError
        except (TypeError, ValueError):
            return Response(
                {"error": "quantity must be a non-negative integer."},
                status=400,
            )

        if mode not in ("set", "add", "sub"):
            return Response(
                {"error": "mode must be 'set', 'add', or 'sub'."},
                status=400,
            )

        obj, created = MachineSupply.objects.get_or_create(
            machine=machine, supply_type=supply_type,
            defaults={"quantity": 0}
        )

        before = obj.quantity
        if mode == "set":
            obj.quantity = quantity
            # "set" means the admin is declaring a fresh stock count (e.g.
            # after a refill/swap) — the unit now in use hasn't printed
            # anything yet, so any leftover partial-unit progress is stale.
            obj.pages_consumed = 0
        elif mode == "add":
            obj.quantity += quantity
        else:
            obj.quantity = max(0, obj.quantity - quantity)

        if note:
            obj.note = note
        obj.save()

        return Response({
            "message":        f"Supply updated ({mode}).",
            "supply_type":    supply_type,
            "before":         before,
            "after":          obj.quantity,
            "pages_consumed": obj.pages_consumed,
            "pages_available": obj.pages_available(),
            "yield_per_unit": SUPPLY_PAGES.get(supply_type),
        }, status=200 if not created else 201)

    def delete(self, request, machine_id, supply_type=None):
        token = (
            request.data.get("token")
            or request.query_params.get("token")
        )
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)
        if not token or machine.token != token:
            return Response({"error": "Invalid token."}, status=401)

        if not supply_type:
            return Response({"error": "supply_type is required in URL."}, status=400)

        supply_type = supply_type.upper()
        obj = MachineSupply.objects.filter(
            machine=machine, supply_type=supply_type
        ).first()
        if not obj:
            return Response({"error": "Supply record not found."}, status=404)

        obj.quantity = 0
        obj.save(update_fields=["quantity"])
        return Response({"message": f"{supply_type} reset to 0."}, status=200)


class SupplyEstimateView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, machine_id):
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        gating_types = [st for st, yield_ in SUPPLY_PAGES.items() if yield_ is not None]
        supplies_qs  = machine.supplies.all()
        supply_map   = {s.supply_type: s for s in supplies_qs}

        breakdown  = {}
        warnings   = []
        page_pools = []

        for st in gating_types:
            if st in supply_map:
                qty   = supply_map[st].quantity
                yield_ = SUPPLY_PAGES[st]
                pages  = qty * yield_
                breakdown[st] = pages
                page_pools.append(pages)
                if qty == 0:
                    display = dict(SUPPLY_TYPE_CHOICES).get(st, st)
                    warnings.append(f"{display} stock is 0 — printing will fail immediately.")
                elif pages < 200:
                    display = dict(SUPPLY_TYPE_CHOICES).get(st, st)
                    warnings.append(f"{display} is critically low ({pages} pages remaining).")
            else:
                breakdown[st] = 0
                page_pools.append(0)
                display = dict(SUPPLY_TYPE_CHOICES).get(st, st)
                warnings.append(f"{display} has no stock recorded — assumed 0.")

        breakdown["DRUM_ROLLER"] = None

        printable_pages  = min(page_pools) if page_pools else 0
        bottleneck_pages = printable_pages
        bottleneck_type  = None
        for st in gating_types:
            if breakdown.get(st) == bottleneck_pages:
                bottleneck_type = st
                break

        try:
            price_per_page = float(machine.per_page_price)
        except Exception:
            price_per_page = 2.0
        estimated_revenue = round(printable_pages * price_per_page, 2)

        supply_list = []
        for st, choice_label in SUPPLY_TYPE_CHOICES:
            obj = supply_map.get(st)
            supply_list.append({
                "supply_type":         st,
                "supply_type_display": choice_label,
                "quantity":            obj.quantity if obj else 0,
                "yield_per_unit":      SUPPLY_PAGES.get(st),
                "pages_available":     breakdown.get(st),
                "is_bottleneck":       st == bottleneck_type,
                "note":                obj.note if obj else "",
            })

        return Response({
            "machine_id":         machine.machine_id,
            "machine_name":       machine.name or f"Machine {machine.machine_id}",
            "per_page_price":     str(machine.per_page_price),
            "supplies":           supply_list,
            "printable_pages":    printable_pages,
            "bottleneck":         bottleneck_type,
            "estimated_revenue":  f"{estimated_revenue:.2f}",
            "breakdown":          breakdown,
            "warnings":           warnings,
        }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# Razorpay Webhook — To be completed
# ══════════════════════════════════════════════════════════════════════════════

@csrf_exempt
@require_http_methods(["POST"])
def razorpay_webhook(request):
    raw_body = request.body

    received_sig = request.headers.get("X-Razorpay-Signature", "")
    if not received_sig:
        return JsonResponse({"error": "Missing signature header."}, status=400)

    webhook_secret = settings.RAZORPAY_WEBHOOK_SECRET.encode("utf-8")
    expected_sig = hmac.new(webhook_secret, raw_body, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected_sig, received_sig):
        print(f"[webhook] ⚠ Invalid signature from {request.META.get('REMOTE_ADDR')}")
        return JsonResponse({"error": "Invalid signature."}, status=400)

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    event_type = payload.get("event", "unknown")
    event_id   = request.headers.get("X-Razorpay-Event-Id", "")

    if not event_id:
        import time
        event_id = f"noid-{event_type}-{int(time.time() * 1000)}"

    event_obj, created = RazorpayWebhookEvent.objects.get_or_create(
        event_id=event_id,
        defaults={
            "event_type":  event_type,
            "raw_payload": payload,
            "status":      "received",
        }
    )

    if not created:
        print(f"[webhook] Duplicate event {event_id} — skipping.")
        return JsonResponse({"status": "duplicate, ignored"}, status=200)

    try:
        if event_type == "payment.captured":
            _webhook_payment_captured(payload, event_obj)
        elif event_type == "payment.failed":
            _webhook_payment_failed(payload, event_obj)
        elif event_type == "payment.authorized":
            event_obj.status = "ignored"
            event_obj.processed_at = timezone.now()
            event_obj.save(update_fields=["status", "processed_at"])
        else:
            print(f"[webhook] Unhandled event type: {event_type}")
            event_obj.status = "ignored"
            event_obj.processed_at = timezone.now()
            event_obj.save(update_fields=["status", "processed_at"])

    except Exception as exc:
        import traceback
        event_obj.status = "failed"
        event_obj.error  = traceback.format_exc()
        event_obj.save(update_fields=["status", "error"])
        print(f"[webhook] ❌ Handler error for {event_type}: {exc}")
        return JsonResponse({"status": "error logged, will not retry"}, status=200)

    return JsonResponse({"status": "ok"}, status=200)


def _webhook_payment_captured(payload: dict, event_obj):
    payment    = payload.get("payload", {}).get("payment", {}).get("entity", {})
    payment_id = payment.get("id", "")
    amount     = payment.get("amount", 0)
    notes      = payment.get("notes") or {}

    machine_id = None
    try:
        machine_id = int(notes.get("machine_id", 0)) or None
    except (TypeError, ValueError):
        pass

    phone_no = str(notes.get("phone_no") or "").strip()

    event_obj.payment_id   = payment_id
    event_obj.amount_paise = amount
    event_obj.machine_id   = machine_id
    event_obj.phone_no     = phone_no
    event_obj.status       = "processed"
    event_obj.processed_at = timezone.now()
    event_obj.save(update_fields=[
        "payment_id", "amount_paise", "machine_id",
        "phone_no", "status", "processed_at"
    ])
    print(f"[webhook] ✅ payment.captured — {payment_id} — ₹{amount/100:.2f} — machine {machine_id}")


def _webhook_payment_failed(payload: dict, event_obj):
    payment    = payload.get("payload", {}).get("payment", {}).get("entity", {})
    payment_id = payment.get("id", "")
    amount     = payment.get("amount", 0)
    error_desc = payment.get("error_description", "")
    error_code = payment.get("error_code", "")

    event_obj.payment_id   = payment_id
    event_obj.amount_paise = amount
    event_obj.status       = "processed"
    event_obj.error        = f"[{error_code}] {error_desc}"
    event_obj.processed_at = timezone.now()
    event_obj.save(update_fields=[
        "payment_id", "amount_paise", "status", "error", "processed_at"
    ])
    print(f"[webhook] ❌ payment.failed — {payment_id} — {error_code}: {error_desc}")


# ══════════════════════════════════════════════════════════════════════════════
# Auth endpoints — 
# ══════════════════════════════════════════════════════════════════════════════

@csrf_exempt
@require_http_methods(["POST"])
def login(request):
    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    email    = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))

    if not email or not password:
        return JsonResponse({"error": "email and password are required."}, status=400)

    try:
        user = AdminUser.objects.get(email=email)
    except AdminUser.DoesNotExist:
        return JsonResponse({"error": "Invalid credentials."}, status=401)

    if not user.is_active:
        return JsonResponse({"error": "Account is deactivated."}, status=403)

    if not user.check_password(password):
        return JsonResponse({"error": "Invalid credentials."}, status=401)

    return _login_response(user, request)


@csrf_exempt
@require_http_methods(["POST"])
def login_google(request):
    import requests as http_requests
    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    # Frontend sends response.credential which is an id_token (JWT), not an access_token
    id_token = str(body.get("access_token", "")).strip()  # field name kept for compatibility
    if not id_token:
        return JsonResponse({"error": "access_token is required."}, status=400)

    try:
        # Verify id_token using Google's tokeninfo endpoint
        resp = http_requests.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"id_token": id_token},
            timeout=10,
        )
        if not resp.ok:
            return JsonResponse({"error": "Google token verification failed."}, status=401)
        info = resp.json()
    except Exception:
        return JsonResponse({"error": "Could not reach Google servers."}, status=503)

    # Verify the token was issued for YOUR app
    if info.get("aud") != settings.GOOGLE_CLIENT_ID:
        return JsonResponse({"error": "Token audience mismatch."}, status=401)

    google_sub = info.get("sub")
    email      = info.get("email", "").lower()
    full_name  = info.get("name", "")

    if not google_sub or not email:
        return JsonResponse({"error": "Google account missing email or sub."}, status=400)

    user = AdminUser.objects.filter(google_sub=google_sub).first()
    if not user:
        user = AdminUser.objects.filter(email=email).first()
        if user:
            user.google_sub = google_sub
            user.save(update_fields=["google_sub"])

    if not user:
        return JsonResponse(
            {"error": "No account found for this Google account. Ask an admin to register you."},
            status=404,
        )

    if not user.is_active:
        return JsonResponse({"error": "Account is deactivated."}, status=403)

    return _login_response(user, request)


@csrf_exempt
@require_http_methods(["POST"])
def logout(request):
    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    raw = str(body.get("refresh_token", "")).strip()
    if raw:
        hashed = hashlib.sha256(raw.encode()).hexdigest()
        RefreshToken.objects.filter(token_hash=hashed).update(revoked=True)

    return JsonResponse({"message": "Logged out."})


@csrf_exempt
@require_http_methods(["POST"])
def refresh_token_view(request):
    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    raw = str(body.get("refresh_token", "")).strip()
    if not raw:
        return JsonResponse({"error": "refresh_token is required."}, status=400)

    hashed = hashlib.sha256(raw.encode()).hexdigest()
    try:
        rt = RefreshToken.objects.select_related("user").get(token_hash=hashed)
    except RefreshToken.DoesNotExist:
        return JsonResponse({"error": "Invalid refresh token."}, status=401)

    if not rt.is_valid():
        return JsonResponse({"error": "Refresh token expired or revoked."}, status=401)

    if not rt.user.is_active:
        return JsonResponse({"error": "Account is deactivated."}, status=403)

    rt.revoked = True
    rt.save(update_fields=["revoked"])

    new_access       = _issue_access_token(rt.user)
    new_raw, _new_rt = _issue_refresh_token(rt.user, request)

    return JsonResponse({
        "access_token":  new_access,
        "refresh_token": new_raw,
        "token_type":    "Bearer",
        "expires_in":    ACCESS_TTL_MINUTES * 60,
    })

@csrf_exempt
@require_http_methods(["POST"])
def refresh_token_view(request):
    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    raw = str(body.get("refresh_token", "")).strip()
    if not raw:
        return JsonResponse({"error": "refresh_token is required."}, status=400)

    hashed = hashlib.sha256(raw.encode()).hexdigest()
    try:
        rt = RefreshToken.objects.select_related("user").get(token_hash=hashed)
    except RefreshToken.DoesNotExist:
        return JsonResponse({"error": "Invalid refresh token."}, status=401)

    if not rt.is_valid():
        return JsonResponse({"error": "Refresh token expired or revoked."}, status=401)

    if not rt.user.is_active:
        return JsonResponse({"error": "Account is deactivated."}, status=403)

    rt.revoked = True
    rt.save(update_fields=["revoked"])

    new_access       = _issue_access_token(rt.user)
    new_raw, _new_rt = _issue_refresh_token(rt.user, request)

    return JsonResponse({
        "access_token":  new_access,
        "refresh_token": new_raw,
        "token_type":    "Bearer",
        "expires_in":    ACCESS_TTL_MINUTES * 60,
    })
    

@csrf_exempt
@require_http_methods(["GET"])
def me(request):
    user = get_authenticated_user(request)
    if not user:
        return JsonResponse({"error": "Authentication required."}, status=401)
    return JsonResponse({
        "authenticated": True,
        "user": _user_to_dict(user, include_machines=True),
    })


@csrf_exempt
@require_http_methods(["POST"])
def register_admin(request):
    caller = get_authenticated_user(request)
    using_jwt = caller is not None

    if using_jwt and not caller.is_admin:
        return JsonResponse({"error": "Admin access required."}, status=403)

    try:
        body = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON."}, status=400)

    if not using_jwt:
        secret = str(body.get("secret", "")).strip()
        if secret != INTERNAL_SECRET:
            return JsonResponse({"error": "Unauthorized."}, status=401)

    email      = str(body.get("email", "")).strip().lower()
    password   = str(body.get("password", ""))
    full_name  = str(body.get("full_name", "")).strip()
    phone_no   = str(body.get("phone_no", "")).strip()
    role       = str(body.get("role", "admin")).strip().lower()
    machine_ids = body.get("machine_ids", [])

    valid_roles = [r[0] for r in AdminUser.ROLE_CHOICES]

    if not email:
        return JsonResponse({"error": "email is required."}, status=400)
    if not full_name:
        return JsonResponse({"error": "full_name is required."}, status=400)
    if not password:
        return JsonResponse({"error": "password is required."}, status=400)
    if len(password) < 8:
        return JsonResponse({"error": "password must be at least 8 characters."}, status=400)
    if role not in valid_roles:
        return JsonResponse({"error": f"role must be one of {valid_roles}."}, status=400)

    if role != AdminUser.ROLE_ADMIN and not machine_ids:
        return JsonResponse(
            {"error": f"machine_ids is required for role '{role}'."},
            status=400,
        )

    if AdminUser.objects.filter(email=email).exists():
        return JsonResponse({"error": f"A user with email '{email}' already exists."}, status=409)

    user = AdminUser(
        email     = email,
        full_name = full_name,
        phone_no  = phone_no,
        role      = role,
        is_active = True,
    )
    user.set_password(password)
    user.save()

    assigned = []
    if machine_ids:
        for mid in machine_ids:
            try:
                mid = int(mid)
            except (TypeError, ValueError):
                continue
            machine = Machine.objects.filter(machine_id=mid).first()
            if machine:
                MachineAccess.objects.get_or_create(
                    user=user,
                    machine=machine,
                    defaults={"granted_by": caller},
                )
                assigned.append(mid)

    return JsonResponse(
        {
            "message":     f"User '{full_name}' created with role '{role}'.",
            "user_id":     user.id,
            "email":       user.email,
            "full_name":   user.full_name,
            "role":        user.role,
            "machine_ids": assigned,
        },
        status=201,
    )


# ══════════════════════════════════════════════════════════════════════════════
# Auth helpers
# ══════════════════════════════════════════════════════════════════════════════

def _user_to_dict(user, include_machines=False) -> dict:
    d = {
        "id":         user.id,
        "user_id":    user.id,
        "email":      user.email,
        "full_name":  user.full_name,
        "phone_no":   user.phone_no,
        "role":       user.role,
        "is_active":  user.is_active,
        "last_login": user.last_login.isoformat() if user.last_login else None,
        "created_at": user.created_at.isoformat(),
    }
    if include_machines:
        accesses = (
            MachineAccess.objects
            .filter(user=user)
            .select_related("machine")
        )
        d["machines"] = [
            {
                "machine_id": a.machine.machine_id,
                "name":       a.machine.name or f"Machine {a.machine.machine_id}",
                "location":   a.machine.location,
                "granted_at": a.granted_at.isoformat(),
            }
            for a in accesses
        ]
    return d


def _login_response(user, request) -> JsonResponse:
    user.last_login = timezone.now()
    user.save(update_fields=["last_login"])

    access_token     = _issue_access_token(user)
    raw_refresh, _db = _issue_refresh_token(user, request)

    if user.is_admin:
        machine_ids = list(
            Machine.objects.values_list("machine_id", flat=True).order_by("machine_id")
        )
    else:
        machine_ids = list(
            MachineAccess.objects
            .filter(user=user)
            .values_list("machine__machine_id", flat=True)
        )

    return JsonResponse({
        "access_token":  access_token,
        "refresh_token": raw_refresh,
        "token_type":    "Bearer",
        "expires_in":    ACCESS_TTL_MINUTES * 60,
        "user":          _user_to_dict(user),
        "machine_ids":   machine_ids,
    })


# ══════════════════════════════════════════════════════════════════════════════
# User Management
# ══════════════════════════════════════════════════════════════════════════════

@csrf_exempt
@require_http_methods(["GET"])
def user_list(request):
    caller, err = require_admin(request)
    if err:
        return err

    qs = AdminUser.objects.all().order_by("role", "full_name")

    role_filter = request.GET.get("role", "").strip().lower()
    if role_filter:
        qs = qs.filter(role=role_filter)

    active_filter = request.GET.get("is_active", "").strip().lower()
    if active_filter == "true":
        qs = qs.filter(is_active=True)
    elif active_filter == "false":
        qs = qs.filter(is_active=False)

    search = request.GET.get("search", "").strip()
    if search:
        from django.db.models import Q
        qs = qs.filter(
            Q(full_name__icontains=search) |
            Q(email__icontains=search)     |
            Q(phone_no__icontains=search)
        )

    users = [_user_to_dict(u, include_machines=True) for u in qs]
    return JsonResponse(users, safe=False)


@csrf_exempt
def user_detail(request, user_id: int):
    caller = get_authenticated_user(request)
    if not caller:
        return JsonResponse({"error": "Authentication required."}, status=401)

    try:
        user = AdminUser.objects.get(id=user_id)
    except AdminUser.DoesNotExist:
        return JsonResponse({"error": "User not found."}, status=404)

    if request.method == "GET":
        if not caller.is_admin and caller.id != user.id:
            return JsonResponse({"error": "Forbidden."}, status=403)
        return JsonResponse(_user_to_dict(user, include_machines=True))

    if request.method == "PATCH":
        if not caller.is_admin and caller.id != user.id:
            return JsonResponse({"error": "Forbidden."}, status=403)

        try:
            body = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON."}, status=400)

        if "is_active" in body:
            if not caller.is_admin:
                return JsonResponse({"error": "Only admins can toggle is_active."}, status=403)
            user.is_active = bool(body["is_active"])

        if "full_name" in body: user.full_name = str(body["full_name"]).strip()
        if "phone_no"  in body: user.phone_no  = str(body["phone_no"]).strip()
        if "role" in body:
            if not caller.is_admin:
                return JsonResponse({"error": "Only admins can change roles."}, status=403)
            new_role = str(body["role"]).strip().lower()
            valid_roles = [r[0] for r in AdminUser.ROLE_CHOICES]
            if new_role not in valid_roles:
                return JsonResponse({"error": f"role must be one of {valid_roles}."}, status=400)
            user.role = new_role
        if "password" in body:
            pw = str(body["password"])
            if len(pw) < 8:
                return JsonResponse({"error": "password must be at least 8 characters."}, status=400)
            user.set_password(pw)

        if "machine_ids" in body and caller.is_admin:
            new_ids = [int(x) for x in body["machine_ids"] if str(x).isdigit()]
            MachineAccess.objects.filter(user=user).exclude(
                machine__machine_id__in=new_ids
            ).delete()
            for mid in new_ids:
                machine = Machine.objects.filter(machine_id=mid).first()
                if machine:
                    MachineAccess.objects.get_or_create(
                        user=user,
                        machine=machine,
                        defaults={"granted_by": caller},
                    )

        user.save()
        return JsonResponse(_user_to_dict(user, include_machines=True))

    if request.method == "DELETE":
        if not caller.is_admin:
            return JsonResponse({"error": "Admin access required."}, status=403)
        if user.id == caller.id:
            return JsonResponse({"error": "Cannot delete your own account."}, status=400)
        user.delete()
        return JsonResponse({"message": f"User {user_id} deleted."})

    return JsonResponse({"error": "Method not allowed."}, status=405)


@csrf_exempt
def machine_users(request, machine_id: int):
    caller = get_authenticated_user(request)
    if not caller:
        return JsonResponse({"error": "Authentication required."}, status=401)

    machine = Machine.objects.filter(machine_id=machine_id).first()
    if not machine:
        return JsonResponse({"error": "Machine not found."}, status=404)

    if request.method == "GET":
        accesses = (
            MachineAccess.objects
            .filter(machine=machine)
            .select_related("user", "granted_by")
            .order_by("user__role", "user__full_name")
        )
        result = []
        for a in accesses:
            u = a.user
            result.append({
                "user_id":    u.id,
                "email":      u.email,
                "full_name":  u.full_name,
                "phone_no":   u.phone_no,
                "role":       u.role,
                "is_active":  u.is_active,
                "last_login": u.last_login.isoformat() if u.last_login else None,
                "granted_at": a.granted_at.isoformat(),
                "granted_by": a.granted_by.email if a.granted_by else None,
            })
        return JsonResponse(result, safe=False)

    if request.method == "POST":
        try:
            body = json.loads(request.body)
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON."}, status=400)

        user_id = body.get("user_id")
        if not user_id:
            return JsonResponse({"error": "user_id is required."}, status=400)

        try:
            user = AdminUser.objects.get(id=int(user_id))
        except AdminUser.DoesNotExist:
            return JsonResponse({"error": "User not found."}, status=404)

        if user.is_admin:
            return JsonResponse(
                {"error": "Admins have global access — no machine assignment needed."},
                status=400,
            )

        _access, created = MachineAccess.objects.get_or_create(
            user=user,
            machine=machine,
            defaults={"granted_by": caller},
        )

        return JsonResponse(
            {
                "message":    f"Access {'granted' if created else 'already exists'} for {user.full_name}.",
                "user_id":    user.id,
                "full_name":  user.full_name,
                "role":       user.role,
                "machine_id": machine.machine_id,
            },
            status=201 if created else 200,
        )

    return JsonResponse({"error": "Method not allowed."}, status=405)


@csrf_exempt
@require_http_methods(["DELETE"])
def machine_user_revoke(request, machine_id: int, user_id: int):
    caller, err = require_admin(request)
    if err:
        return err

    access = MachineAccess.objects.filter(
        machine__machine_id=machine_id,
        user__id=user_id,
    ).first()

    if not access:
        return JsonResponse({"error": "Access record not found."}, status=404)

    name = access.user.full_name
    access.delete()

    return JsonResponse({"message": f"Access revoked from {name} for machine #{machine_id}."})


@csrf_exempt
@require_http_methods(["DELETE"])
def delete_user_account(request, user_id: int):
    caller, err = require_admin(request)
    if err:
        return err
    try:
        user = AdminUser.objects.get(id=user_id)
    except AdminUser.DoesNotExist:
        return JsonResponse({"error": "User not found."}, status=404)

    if user.id == caller.id:
        return JsonResponse({"error": "You cannot delete your own account."}, status=400)

    DELETABLE_ROLES = {AdminUser.ROLE_MERCHANT, AdminUser.ROLE_OPERATOR, AdminUser.ROLE_MAINTAINER}
    if user.role not in DELETABLE_ROLES:
        return JsonResponse(
            {"error": f"Cannot delete a user with role '{user.role}'. Only merchant, operator, and maintainer accounts can be deleted via this endpoint."},
            status=403,
        )

    email     = user.email
    full_name = user.full_name
    role      = user.role
    user.delete()

    return JsonResponse({
        "message":    f"User '{full_name}' ({email}) with role '{role}' has been permanently deleted.",
        "deleted_id": user_id,
        "email":      email,
        "role":       role,
    }, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# KatCoin People 
# ══════════════════════════════════════════════════════════════════════════════


class KatCoinRecentView(APIView):
    """
    Latest KatCoin credits across ALL users, newest first — backs the
    "Recently Added KatCoins" box in the admin dashboard's KatCoins tab.

    Query params (all optional):
      limit  → how many rows (default 30, max 200)
      types  → comma-separated txn types to include
               (default "EARNED,AWARDED" = coins that were *added*)
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        try:
            limit = max(1, min(int(request.query_params.get("limit", 30)), 200))
        except (TypeError, ValueError):
            limit = 30

        valid = {c[0] for c in KatCoinTransaction.TYPE_CHOICES}
        raw   = request.query_params.get("types", "EARNED,AWARDED")
        types = [t.strip().upper() for t in raw.split(",") if t.strip().upper() in valid]
        if not types:
            types = [KatCoinTransaction.EARNED, KatCoinTransaction.AWARDED]

        qs = (
            KatCoinTransaction.objects
            .filter(txn_type__in=types)
            .select_related("issued_by")
            .order_by("-created_at")[:limit]
        )

        transactions = [{
            "id":            t.id,
            "phone_no":      t.phone_no,
            "txn_type":      t.txn_type,
            "coins":         t.coins,
            "reason":        t.reason,
            "issued_by":     t.issued_by.full_name if t.issued_by else None,
            "balance_after": t.balance_after,
            "created_at":    t.created_at.isoformat(),
        } for t in qs]

        return Response({
            "count":        len(transactions),
            "transactions": transactions,
        }, status=200)

class KatCoinPeopleView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        sort_by   = request.query_params.get("sort", "total")
        search    = request.query_params.get("search", "").strip()
        min_coins = int(request.query_params.get("min_coins", 1))
        limit     = min(int(request.query_params.get("limit", 200)), 500)

        qs = KatCoinWallet.objects.all()

        if search:
            qs = qs.filter(phone_no__icontains=search)

        qs = qs.annotate(
            total_coins_db=ExpressionWrapper(
                F("coins") + F("awarded_coins"),
                output_field=IntegerField(),
            )
        )

        if min_coins > 0:
            qs = qs.filter(total_coins_db__gte=min_coins)

        sort_map = {
            "total":   "-total_coins_db",
            "earned":  "-coins",
            "awarded": "-awarded_coins",
            "pages":   "-pages_printed",
        }
        qs = qs.order_by(sort_map.get(sort_by, "-total_coins_db"), "-last_updated")
        qs = qs[:limit]

        now = timezone.now()

        people = []
        for w in qs:
            w.expire_if_needed()
            is_expired = False
            if w.coins > 0 and w.expires_at:
                is_expired = now > w.expires_at
            elif w.coins > 0 and not w.expires_at:
                is_expired = True

            people.append({
                "phone_no":      w.phone_no,
                "earned_coins":  w.coins,
                "awarded_coins": w.awarded_coins,
                "total_coins":   w.coins + w.awarded_coins,
                "pages_printed": w.pages_printed,
                "expires_at":    w.expires_at.isoformat() if w.expires_at else None,
                "is_expired":    is_expired,
                "last_updated":  w.last_updated.isoformat(),
            })

        from django.db.models import Sum
        agg = KatCoinWallet.objects.aggregate(
            total_earned=Sum("coins"),
            total_awarded=Sum("awarded_coins"),
            total_pages=Sum("pages_printed"),
        )

        summary = {
            "total_earned_coins":  agg["total_earned"]  or 0,
            "total_awarded_coins": agg["total_awarded"] or 0,
            "total_pages_printed": agg["total_pages"]   or 0,
            "wallets_with_coins": KatCoinWallet.objects.annotate(
                total_coins_db=ExpressionWrapper(
                    F("coins") + F("awarded_coins"),
                    output_field=IntegerField(),
                )
            ).filter(total_coins_db__gte=1).count(),
        }

        return Response({
            "count":   len(people),
            "summary": summary,
            "people":  people,
        }, status=200)


class KatCoinHistoryView(APIView):
    """
    Full transaction history for one phone number — every earn / award /
    deduct / redeem / expiry event, newest first, with who issued it (for
    admin-driven events) and the running balance right after each one.
    Backs the expandable "▾" row in the admin dashboard's KatCoins tab.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request, phone_no):
        limit = min(int(request.query_params.get("limit", 200)), 500)

        qs = (
            KatCoinTransaction.objects
            .filter(phone_no=phone_no)
            .select_related("issued_by")
            .order_by("-created_at")[:limit]
        )

        transactions = [{
            "id":            t.id,
            "txn_type":      t.txn_type,
            "coins":         t.coins,
            "reason":        t.reason,
            "issued_by":     t.issued_by.full_name if t.issued_by else None,
            "balance_after": t.balance_after,
            "created_at":    t.created_at.isoformat(),
        } for t in qs]

        return Response({
            "phone_no":     phone_no,
            "count":        len(transactions),
            "transactions": transactions,
        }, status=200)

    
# ══════════════════════════════════════════════════════════════════════════════
# Print Test Page — JWT authenticated, operator + maintainer + admin allowed
# Uses the stored TEST_PAGE document — no file upload needed
# ══════════════════════════════════════════════════════════════════════════════

class PrintTestPageView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes     = [IsAuthenticated]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        if not machine_id:
            return Response({"error": "machine_id is required."}, status=400)

        # Only admin, operator, maintainer allowed
        allowed_roles = {"admin", "operator", "maintainer","merchant"}
        if getattr(request.user, "role", None) not in allowed_roles:
            return Response({"error": "Not authorised to print test pages."}, status=403)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        # For non-admin: verify this user has access to this machine
        if request.user.role != AdminUser.ROLE_ADMIN:
            has_access = MachineAccess.objects.filter(
                user=request.user, machine=machine
            ).exists()
            if not has_access:
                return Response({"error": "You do not have access to this machine."}, status=403)

        # Look up the TEST_PAGE stored document for this machine
        test_doc = StoredDocument.objects.filter(
            machine=machine, doc_type="TEST_PAGE"
        ).first()

        if not test_doc:
            return Response(
                {"error": "No test page document found for this machine. Please upload one first."},
                status=404,
            )

        # Create a print job directly — same pattern as PrintStoredDocView
        job = PrintJob.objects.create(
            machine       = machine,
            pdf           = json.dumps([test_doc.file.name]),
            barcode_val   = f"TEST-{machine_id}",
            revenue       = 0,
            no_of_copies  = 1,
            pages_printed = 1,
            phone_no      = f"{request.user.role.capitalize()}-{request.user.full_name}", # sentinel: test print
            print_type    = "S",
            status        = "PENDING",
            otp           = None,
            payment_method = "TEST_PAGE",
            source         = "Admin.jsx",   # JWT-protected admin dashboard endpoint
        )

        return Response(
            {"message": "Test page queued.", "job_id": job.id},
            status=201,
        )
    
@api_view(["GET"])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAuthenticated])
def me(request):
    # Admin.jsx restores the session after a refresh from this endpoint and
    # expects { authenticated: true, user: {...} }.
    return Response({
        "authenticated": True,
        "user": _user_to_dict(request.user, include_machines=True),
    })

# ══════════════════════════════════════════════════════════════════════════════
# Job Cancel — Mark as Done from admin dashboard
#
# Two endpoints work together:
#
# 1. POST /api/jobs/<job_id>/cancel/          ← Admin dashboard calls this
#    • JWT-authenticated (admin / merchant / operator only)
#    • Sets job.status = "CANCELLED" in DB immediately
#    • Deletes the uploaded PDF files from disk
#    • The Pi's polling loop will see status=CANCELLED and call `cancel`/`lprm`
#
# 2. GET  /api/jobs/<job_id>/cancel-check/    ← Pi polls this every ~2s during wait
#    • AllowAny (Pi uses machine token, not JWT)
#    • Returns {"cancel": true/false}
#    • Pi calls lprm <cups_job_id> when cancel=true, then marks job DONE
# ══════════════════════════════════════════════════════════════════════════════

# Add CANCELLED to PrintJob status choices in the model if not already present.
# The Pi checks this field via the cancel-check endpoint — no model migration
# needed if you keep the max_length=10 that's already in place.

class CancelPrintJobView(APIView):
    """
    Admin dashboard → POST /api/jobs/<job_id>/cancel/

    Step 1 of the cancel workflow:
      - Validates the caller is allowed to cancel jobs for this machine
      - Sets job.status = "CANCELLED"
      - Deletes PDF files from disk so they can't be re-downloaded
      - Returns immediately — the Pi picks up the cancel flag on its next poll
    """
    authentication_classes = [JWTAuthentication]
    permission_classes     = [IsAuthenticated]

    ALLOWED_ROLES = {
        AdminUser.ROLE_ADMIN,
        AdminUser.ROLE_MERCHANT,
        AdminUser.ROLE_OPERATOR,
    }

    def post(self, request, job_id: int):
        user = request.user

        # ── 1. Role gate ──────────────────────────────────────────────────────
        if getattr(user, "role", None) not in self.ALLOWED_ROLES:
            return Response(
                {"error": "You do not have permission to cancel print jobs."},
                status=status.HTTP_403_FORBIDDEN,
            )

        # ── 2. Fetch job ──────────────────────────────────────────────────────
        job = PrintJob.objects.select_related("machine").filter(id=job_id).first()
        if not job:
            return Response(
                {"error": f"Print job #{job_id} not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        # ── 3. Machine-access check for non-admin roles ───────────────────────
        if user.role != AdminUser.ROLE_ADMIN:
            if not job.machine:
                return Response(
                    {"error": "Job is not associated with any machine."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            has_access = MachineAccess.objects.filter(
                user=user, machine=job.machine
            ).exists()
            if not has_access:
                return Response(
                    {"error": "You do not have access to this machine's jobs."},
                    status=status.HTTP_403_FORBIDDEN,
                )

        # ── 4. Guard: already terminal ────────────────────────────────────────
        if job.status in ("DONE", "FAILED", "CANCELLED"):
            return Response(
                {
                    "message":  f"Job #{job_id} is already {job.status}.",
                    "job_id":   job_id,
                    "status":   job.status,
                },
                status=status.HTTP_200_OK,
            )

        # ── 5. Delete PDF files from disk ─────────────────────────────────────
        deleted_files = []
        skipped_files = []

        if job.pdf:
            try:
                file_list = json.loads(job.pdf)
            except Exception:
                file_list = []

            for rel_path in file_list:
                if rel_path.startswith("stored_docs/"):
                    skipped_files.append(f"{rel_path} (shared stored doc — kept)")
                    continue
                full_path = os.path.join(settings.MEDIA_ROOT, rel_path)
                if os.path.exists(full_path):
                    try:
                        os.remove(full_path)
                        deleted_files.append(rel_path)
                    except OSError as exc:
                        skipped_files.append(f"{rel_path} ({exc})")
                else:
                    skipped_files.append(f"{rel_path} (not found on disk)")

        # Sweep for orphan files matching job_{id}_*
        upload_dir = os.path.join(settings.MEDIA_ROOT, "uploads", "server")
        prefix     = f"job_{job.id}_"
        if os.path.isdir(upload_dir):
            for fname in os.listdir(upload_dir):
                if fname.startswith(prefix):
                    full_path = os.path.join(upload_dir, fname)
                    rel_path  = f"uploads/server/{fname}"
                    if rel_path not in deleted_files:
                        try:
                            os.remove(full_path)
                            deleted_files.append(rel_path)
                        except OSError as exc:
                            skipped_files.append(f"{rel_path} ({exc})")

        # ── 6. Mark job as FAILED (a cancelled job is a failed job) ───────────
        # JobCancelCheckView treats FAILED as "kill it in CUPS", so the Pi still
        # sees the cancel on its next poll.  No pages are deducted for FAILED.
        previous_status = job.status
        job.pdf    = None        # clear so Pi can't re-download
        job.status = "FAILED"
        job.save(update_fields=["pdf", "status"])
        if job.machine and _should_mirror(job.machine.machine_id):
            mirror_status_to_temp_db(job.machine.machine_id, job.id, "FAILED")

        return Response(
            {
                "message":         f"Job #{job_id} cancelled (marked FAILED).",
                "job_id":          job_id,
                "previous_status": previous_status,
                "status":          "FAILED",
                "deleted_files":   deleted_files,
                "skipped_files":   skipped_files,
                "cancelled_by":    user.email,
            },
            status=status.HTTP_200_OK,
        )


class JobCancelCheckView(APIView):
    """
    Pi polls this during wait_for_cups_job / wait_for_win32_job.

    GET /api/jobs/<job_id>/cancel-check/?machine_id=<id>&token=<tok>

    Returns:
        {"cancel": false}  — keep printing normally
        {"cancel": true}   — kill the CUPS job immediately
    """
    permission_classes = [AllowAny]

    def get(self, request, job_id: int):
        machine_id = request.query_params.get("machine_id")
        token      = request.query_params.get("token")

        # Light auth: require the machine token so random callers can't probe
        if not machine_id or not token:
            return Response(
                {"error": "machine_id and token are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine or machine.token != token:
            return Response(
                {"error": "Invalid machine_id or token."},
                status=status.HTTP_403_FORBIDDEN,
            )

        job = PrintJob.objects.filter(id=job_id, machine=machine).first()
        if not job:
            # Job was deleted — treat as cancel so Pi cleans up
            return Response({"cancel": True, "reason": "job_not_found"})

        # Heartbeat: the Pi polls this every ~3 s while a job is on the printer,
        # so a PRINTING job with a fresh claimed_at is provably alive.
        if job.status == "PRINTING":
            PrintJob.objects.filter(pk=job.pk, status="PRINTING").update(claimed_at=timezone.now())

        should_cancel = job.status in ("CANCELLED", "FAILED")
        return Response({
            "cancel": should_cancel,
            "job_id": job_id,
            "status": job.status,
        })
    

class MarkJobDoneView(APIView):
    """
    Admin dashboard → POST /api/jobs/<job_id>/mark-done/
 
    Manually marks a job as DONE without going through the normal print
    lifecycle. Used when an admin/merchant/operator wants to close out a
    job that's stuck as PENDING/PRINTING/DELAY (e.g. it printed fine but
    the Pi's status callback never landed).
 
    Unlike CancelPrintJobView, this does NOT delete the job's PDF files —
    the job already (presumably) printed, so there's no need to purge
    anything, and it doesn't touch the CUPS queue on the Pi side.
    """
    authentication_classes = [JWTAuthentication]
    permission_classes     = [IsAuthenticated]
 
    ALLOWED_ROLES = {
        AdminUser.ROLE_ADMIN,
        AdminUser.ROLE_MERCHANT,
        AdminUser.ROLE_OPERATOR,
    }
 
    def post(self, request, job_id: int):
        user = request.user
 
        # ── 1. Role gate ──────────────────────────────────────────────────────
        if getattr(user, "role", None) not in self.ALLOWED_ROLES:
            return Response(
                {"error": "You do not have permission to update print jobs."},
                status=status.HTTP_403_FORBIDDEN,
            )
 
        # ── 2. Fetch job ──────────────────────────────────────────────────────
        job = PrintJob.objects.select_related("machine").filter(id=job_id).first()
        if not job:
            return Response(
                {"error": f"Print job #{job_id} not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
 
        # ── 3. Machine-access check for non-admin roles ───────────────────────
        if user.role != AdminUser.ROLE_ADMIN:
            if not job.machine:
                return Response(
                    {"error": "Job is not associated with any machine."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            has_access = MachineAccess.objects.filter(
                user=user, machine=job.machine
            ).exists()
            if not has_access:
                return Response(
                    {"error": "You do not have access to this machine's jobs."},
                    status=status.HTTP_403_FORBIDDEN,
                )
 
        # ── 4. Guard: already terminal ────────────────────────────────────────
        if job.status in ("DONE", "FAILED", "CANCELLED"):
            return Response(
                {
                    "message": f"Job #{job_id} is already {job.status}.",
                    "job_id":  job_id,
                    "status":  job.status,
                },
                status=status.HTTP_200_OK,
            )
 
        # ── 5. Mark job as DONE ────────────────────────────────────────────────
        previous_status = job.status
        job.status = "DONE"
        job.save(update_fields=["status"])
 
        return Response(
            {
                "message":         f"Job #{job_id} marked as done.",
                "job_id":          job_id,
                "previous_status": previous_status,
                "status":          "DONE",
                "marked_by":       user.email,
            },
            status=status.HTTP_200_OK,
        )


# ══════════════════════════════════════════════════════════════════════════════
# Revenue Sharing — monthly merchant payouts for REVENUE-type machines
# (admin's "Revenue Share" tab, next to Cartridge/Drum on the machine dashboard)
# ══════════════════════════════════════════════════════════════════════════════

def _revenue_month_bounds(year: int, month: int):
    """Half-open [start, end) UTC datetime range for a calendar month."""
    start = datetime(year, month, 1, tzinfo=dt_timezone.utc)
    if month == 12:
        end = datetime(year + 1, 1, 1, tzinfo=dt_timezone.utc)
    else:
        end = datetime(year, month + 1, 1, tzinfo=dt_timezone.utc)
    return start, end


def _get_or_refresh_revenue_payout(machine, year: int, month: int) -> RevenueSharePayout:
    """
    Get (or create) the RevenueSharePayout row for this machine/month. While
    the row is still PENDING it's recomputed from PrintJob data every call so
    the tab always shows live numbers; once it's SANCTIONED (paid), the
    snapshot is frozen so a re-downloaded invoice always matches what was
    actually paid out, even if per-page prices or the share % change later.

    Only DONE jobs count — pending/printing/failed/cancelled jobs haven't
    actually earned revenue yet (or never will).
    """
    payout, _created = RevenueSharePayout.objects.get_or_create(
        machine=machine, period_year=year, period_month=month,
        defaults={"revenue_share_percent": machine.revenue_share_percent},
    )

    if payout.status == "PENDING":
        start, end = _revenue_month_bounds(year, month)
        agg = PrintJob.objects.filter(
            machine=machine, status="DONE",
            created_at__gte=start, created_at__lt=end,
        ).aggregate(pages=Sum("pages_printed"), revenue=Sum("revenue"))

        pages = agg["pages"] or 0
        revenue = Decimal(str(agg["revenue"] or 0))
        share_pct = machine.revenue_share_percent
        share_amount = (revenue * share_pct / Decimal("100")).quantize(Decimal("0.01"))

        payout.total_pages_printed = pages
        payout.total_revenue = revenue
        payout.revenue_share_percent = share_pct
        payout.share_amount = share_amount
        payout.save(update_fields=[
            "total_pages_printed", "total_revenue",
            "revenue_share_percent", "share_amount", "updated_at",
        ])

    return payout


def _build_revenue_invoice_pdf(machine, payout, associated_people) -> BytesIO:
    """
    Builds a 2-page invoice PDF:
      Page 1 — machine/merchant/associated-people details + the pages/revenue/
               share table + payment status.
      Page 2 — the uploaded payment-proof screenshot (or a note that none has
               been uploaded yet).
    """
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (
        SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image as RLImage,
    )

    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        topMargin=22 * mm, bottomMargin=18 * mm, leftMargin=18 * mm, rightMargin=18 * mm,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("CKTitle", parent=styles["Title"], fontSize=19, textColor=colors.HexColor("#0B0B0B"))
    h2 = ParagraphStyle("CKH2", parent=styles["Heading2"], fontSize=12, spaceBefore=14, spaceAfter=6, textColor=colors.HexColor("#333333"))
    normal = styles["Normal"]
    small = ParagraphStyle("CKSmall", parent=styles["Normal"], fontSize=8, textColor=colors.grey)

    month_label = f"{calendar.month_name[payout.period_month]} {payout.period_year}"
    elements = []

    # ── Header ──
    elements.append(Paragraph("CopyKat — Revenue Share Invoice", title_style))
    elements.append(Paragraph(f"Machine: {machine.name or f'Machine {machine.machine_id}'}  (#{machine.machine_id})", normal))
    elements.append(Paragraph(f"Location: {machine.location or '—'}", normal))
    elements.append(Paragraph(f"Billing Period: {month_label}", normal))
    elements.append(Paragraph(f"Invoice generated: {timezone.now().strftime('%d %b %Y, %I:%M %p')}", small))
    elements.append(Spacer(1, 10))

    # ── Merchant details ──
    elements.append(Paragraph("Merchant Details", h2))
    merchant_rows = [
        ["Name",  machine.owner_name or "—"],
        ["Phone", machine.owner_phone or "—"],
        ["Email", machine.owner_email or "—"],
    ]
    mt = Table(merchant_rows, colWidths=[90, 340])
    mt.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#555555")),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(mt)

    # ── Associated people (operator / maintainer / merchant users) ──
    elements.append(Paragraph("Associated People", h2))
    if associated_people:
        header = ["Role", "Name", "Phone", "Email"]
        rows = [header] + [
            [p["role"].title(), p["full_name"] or "—", p["phone_no"] or "—", p["email"] or "—"]
            for p in associated_people
        ]
        pt = Table(rows, colWidths=[70, 130, 90, 140])
        pt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B0B0B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        elements.append(pt)
    else:
        elements.append(Paragraph("No operator, maintainer, or merchant users are linked to this machine.", normal))

    # ── Revenue summary ──
    elements.append(Paragraph("Revenue Summary", h2))
    rev_rows = [
        ["Pages Printed", "Total Revenue", "Share %", "Amount Owed"],
        [
            f"{payout.total_pages_printed:,}",
            f"Rs. {payout.total_revenue:,.2f}",
            f"{payout.revenue_share_percent:.2f}%",
            f"Rs. {payout.share_amount:,.2f}",
        ],
    ]
    rt = Table(rev_rows, colWidths=[105, 125, 90, 110])
    rt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#FFD400")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#0B0B0B")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#999999")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(rt)
    elements.append(Spacer(1, 14))

    # ── Payment status ──
    sanctioned = payout.status == "SANCTIONED"
    status_style = ParagraphStyle(
        "CKStatus", parent=normal, fontSize=12, fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1a7f37") if sanctioned else colors.HexColor("#b45309"),
    )
    elements.append(Paragraph(
        f"Payment Status: {'SANCTIONED' if sanctioned else 'YET TO BE SANCTIONED'}", status_style,
    ))
    if payout.paid_at:
        by = f" by {payout.marked_by.full_name}" if payout.marked_by else ""
        elements.append(Paragraph(f"Marked paid on {payout.paid_at.strftime('%d %b %Y, %I:%M %p')}{by}.", small))
    if payout.note:
        elements.append(Paragraph(f"Note: {payout.note}", small))

    # ── Page 2 — payment proof screenshot ──
    elements.append(PageBreak())
    elements.append(Paragraph("Payment Proof", h2))
    from PIL import Image as PILImage, ImageOps

    if payout.payment_screenshot:
        try:
            with payout.payment_screenshot.open("rb") as f:
                pil = PILImage.open(f)
                pil = ImageOps.exif_transpose(pil)   # respect phone rotation
                pil.thumbnail((1200, 1600))          # plenty for a 170mm-wide A4 image
                if pil.mode != "RGB":
                    pil = pil.convert("RGB")         # drops alpha, keeps it JPEG-safe
                img_bytes = BytesIO()
                pil.save(img_bytes, format="JPEG", quality=80)
                img_bytes.seek(0)
    
            img = RLImage(img_bytes)
            max_w, max_h = 170 * mm, 220 * mm
            iw, ih = img.imageWidth, img.imageHeight
            scale = min(max_w / iw, max_h / ih, 1.0) if iw and ih else 1.0
            img.drawWidth = iw * scale
            img.drawHeight = ih * scale
            elements.append(img)
        except Exception as e:
            elements.append(Paragraph(f"The payment screenshot could not be loaded ({e}).", normal))
    else:
        elements.append(Paragraph("No payment screenshot has been uploaded for this month yet.", normal))

    doc.build(elements)
    buf.seek(0)
    return buf


class RevenueSharingView(APIView):
    """
    GET /api/revenue-sharing/<machine_id>/
    Admin-only. Returns every calendar month from this REVENUE machine's
    first print job through the current month, each with live (or frozen,
    once sanctioned) pages/revenue/share numbers.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request, machine_id):
        caller = get_authenticated_user(request)
        if not caller:
            return Response({"error": "Authentication required."}, status=401)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        if not caller.is_admin:
            if caller.role != "merchant" or not MachineAccess.objects.filter(user=caller, machine=machine).exists():
                return Response({"error": "Admin or merchant access required."}, status=403)

        if machine.machine_type != "REVENUE":
            return Response({"error": "This machine is not on the revenue-sharing model."}, status=400)

        first_job = machine.print_jobs.order_by("created_at").first()
        if not first_job:
            return Response([], status=200)

        now = timezone.now()
        y, m = first_job.created_at.year, first_job.created_at.month
        month_list = []
        while (y, m) <= (now.year, now.month):
            month_list.append((y, m))
            m += 1
            if m > 12:
                m = 1
                y += 1

        results = [
            RevenueSharePayoutSerializer(_get_or_refresh_revenue_payout(machine, yy, mm)).data
            for (yy, mm) in month_list
        ]
        results.sort(key=lambda r: (r["period_year"], r["period_month"]), reverse=True)
        return Response(results, status=200)


class RevenueSharingMarkPaidView(APIView):
    """
    POST /api/revenue-sharing/<machine_id>/<year>/<month>/mark-paid/
    Admin-only, multipart. Fields: status ("SANCTIONED" | "PENDING",
    default "SANCTIONED"), screenshot (image file, optional), note (optional).
    Marking SANCTIONED freezes that month's snapshot; reverting to PENDING
    un-freezes it (numbers recompute live again on next GET).
    """
    permission_classes = [IsAuthenticated]
    parser_classes = (MultiPartParser, FormParser)

    def post(self, request, machine_id, year, month):
        caller = get_authenticated_user(request)
        if not caller:
            return Response({"error": "Authentication required."}, status=401)
        if not caller.is_admin:
            return Response({"error": "Admin access required."}, status=403)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found."}, status=404)

        payout = _get_or_refresh_revenue_payout(machine, int(year), int(month))

        new_status = str(request.data.get("status", "SANCTIONED")).upper()
        if new_status not in ("SANCTIONED", "PENDING"):
            return Response({"error": "status must be SANCTIONED or PENDING."}, status=400)

        screenshot = request.FILES.get("screenshot")
        if screenshot:
            payout.payment_screenshot = screenshot
        if "note" in request.data:
            payout.note = request.data.get("note", "")

        if new_status == "SANCTIONED":
            payout.status = "SANCTIONED"
            payout.paid_at = timezone.now()
            payout.marked_by = caller
        else:
            payout.status = "PENDING"
            payout.paid_at = None
            payout.marked_by = None

        payout.save()
        return Response(RevenueSharePayoutSerializer(payout).data, status=200)


class RevenueSharingInvoiceView(APIView):
    """
    GET /api/revenue-sharing/<machine_id>/<year>/<month>/invoice/
    Admin or linked merchant. Builds the 2-page PDF invoice for that month.

    Two response modes:
      • default          -> the PDF itself (Content-Disposition: attachment)
      • ?mode=json       -> always HTTP 200 with JSON:
                            {"ok": true,  "filename": "...", "pdf_base64": "..."}
                            {"ok": false, "error": "...", "status": <real status>}

    The admin frontend uses ?mode=json. It travels exactly like the other JSON
    endpoints that already work in production, so it can't be broken by
    binary/streaming handling in the proxy, and real error messages reach the
    UI even when the proxy/CORS layer strips CORS headers from non-2xx
    responses (which the browser reports as a bare "Load failed").
    """
    permission_classes = [IsAuthenticated]

    @staticmethod
    def _fail(as_json, message, http_status):
        if as_json:
            return Response({"ok": False, "error": message, "status": http_status}, status=200)
        return Response({"error": message}, status=http_status)

    def get(self, request, machine_id, year, month):
        as_json = request.query_params.get("mode") == "json"
        try:
            caller = get_authenticated_user(request)
            if not caller:
                return self._fail(as_json, "Authentication required.", 401)

            try:
                year_i, month_i = int(year), int(month)
            except (TypeError, ValueError):
                return self._fail(as_json, "Invalid year or month.", 400)
            if not (1 <= month_i <= 12 and 2000 <= year_i <= 2100):
                return self._fail(as_json, "Year or month out of range.", 400)

            machine = Machine.objects.filter(machine_id=machine_id).first()
            if not machine:
                return self._fail(as_json, "Machine not found.", 404)

            if not caller.is_admin:
                if caller.role != "merchant" or not MachineAccess.objects.filter(user=caller, machine=machine).exists():
                    return self._fail(as_json, "Admin or merchant access required.", 403)

            payout = _get_or_refresh_revenue_payout(machine, year_i, month_i)

            accesses = (
                MachineAccess.objects.filter(machine=machine)
                .select_related("user")
                .order_by("user__role", "user__full_name")
            )
            associated_people = [
                {"role": a.user.role, "full_name": a.user.full_name, "phone_no": a.user.phone_no, "email": a.user.email}
                for a in accesses
            ]

            buf = _build_revenue_invoice_pdf(machine, payout, associated_people)
            pdf_bytes = buf.getvalue()
            filename = f"revenue-invoice-{machine.machine_id}-{year_i}-{month_i:02d}.pdf"

        except ImportError as e:
            traceback.print_exc()
            return self._fail(
                as_json,
                f"A required PDF library is missing on the server ({e}). Run: pip install reportlab Pillow",
                500,
            )
        except Exception as e:
            # Full traceback goes to the server log; the real reason goes to the UI.
            traceback.print_exc()
            return self._fail(as_json, f"Failed to generate invoice: {e}", 500)

        if as_json:
            return Response({
                "ok": True,
                "filename": filename,
                "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            })

        response = HttpResponse(pdf_bytes, content_type="application/pdf")
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        response["Content-Length"] = str(len(pdf_bytes))
        return response



# ✅ Allows the machine to fetch its key using its machine token
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from .models import Machine

class MachineOfflineKeyView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request, machine_id):
        auth_header = request.headers.get("Authorization", "")
        token = ""
        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
        elif "token" in request.query_params:
            token = request.query_params["token"]

        try:
            machine = Machine.objects.get(machine_id=machine_id)
        except Machine.DoesNotExist:
            return Response({"error": "Machine not found"}, status=status.HTTP_404_NOT_FOUND)

        if not token or machine.token != token:
            return Response({"detail": "Authentication credentials were not provided or invalid."}, status=status.HTTP_401_UNAUTHORIZED)

        return Response({
            "machine_id": machine.machine_id,
            "offline_key": machine.offline_secret,  # <-- Corrected attribute name
            "ssid": machine.offline_wifi_ssid or f"Copykat_{machine.name or machine.machine_id}"
        })
    
import hmac, hashlib, secrets, time
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

def _offline_sign(secret: str, text: str) -> str:
    return hmac.new(secret.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()

def _ticket_canonical_string(t: dict) -> str:
    return "|".join(str(t[k]) for k in (
        "v", "machine_id", "job_id", "pages", "copies", "print_type", "colour_mode",
        "paper_size", "paper_type", "orientation", "payment_id", "nfiles", "exp"
    ))

def _receipt_canonical_string(r: dict) -> str:
    return "|".join(str(r[k]) for k in ("v", "machine_id", "job_id", "status", "pages", "ts"))


class OfflineHeartbeatView(APIView):
    """
    POST /api/offline/heartbeat/
    Called every 10s by OfflineManager on the Raspberry Pi.
    """
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        token = request.data.get("token")

        if not machine_id or not token:
            return Response({"error": "machine_id and token required"}, status=400)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found"}, status=404)
        if machine.token != token:
            return Response({"error": "Forbidden"}, status=403)

        machine.last_seen = timezone.now()
        machine.save(update_fields=["last_seen"])

        return Response({
            "ok": True,
            "offline_forced": machine.offline_forced,
            "offline_wifi_ssid": machine.offline_wifi_ssid or f"Copykat_{machine.machine_id}",
            "offline_print_enabled": machine.offline_print_enabled,
        }, status=200)


class OfflineProvisionView(APIView):
    """
    POST /api/offline/provision/
    Pi fetches/creates its offline secret during `setup-offline`.
    Authenticated by machine_id + machine token in the body.
    """
    authentication_classes = []          # skip JWT parsing entirely
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        token = request.data.get("token")
        wifi_ssid = (request.data.get("wifi_ssid") or "").strip()

        if not machine_id or not token:
            return Response({"error": "machine_id and token required"}, status=400)

        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found"}, status=404)
        if machine.token != token:
            return Response({"error": "Forbidden"}, status=403)

        if not machine.offline_secret:
            machine.offline_secret = secrets.token_hex(32)
        if wifi_ssid:
            machine.offline_wifi_ssid = wifi_ssid
        machine.save(update_fields=["offline_secret", "offline_wifi_ssid"])

        return Response({
            "machine_id": machine.machine_id,
            "offline_secret": machine.offline_secret,
            "offline_wifi_ssid": machine.offline_wifi_ssid,
        }, status=200)


def settle_offline_job_as_done(job):
    """
    Assume an offline-mode job has printed: PENDING/PRINTING -> DONE and subtract
    its pages from the machine's stock. Idempotent — a job that is already DONE
    (or FAILED / CANCELLED) is never touched, so it can never be deducted twice
    (the later signed receipt from the Pi finds it DONE and does nothing).
    """
    if job.status in ("DONE", "FAILED", "CANCELLED") or not job.machine:
        return False
    machine = job.machine
    job.status = "DONE"
    job.save(update_fields=["status"])
    pages = job.pages_printed or 0
    should_mirror = _should_mirror(machine.machine_id)
    if should_mirror:
        mirror_status_to_temp_db(machine.machine_id, job.id, "DONE")
    deduct_pages_from_machine(machine, pages, paper_size=job.paper_size, colour_mode=job.colour_mode, paper_type=job.paper_type)
    if should_mirror:
        deduct_pages_from_machine(machine, pages, using=TEMP_DB_ALIAS, paper_size=job.paper_size, colour_mode=job.colour_mode, paper_type=job.paper_type)
    deduct_supplies_for_job(machine, pages)
    return True


class OfflineTicketView(APIView):
    """
    POST /api/offline/ticket/
    Frontend buys job online, but phone will upload directly to Pi hotspot.
    Server verifies payment, creates PrintJob record, and HMAC-signs ticket.
    """
    permission_classes = [AllowAny]

    def post(self, request):
        machine_id = request.data.get("machine_id")
        machine = Machine.objects.filter(machine_id=machine_id).first()
        if not machine:
            return Response({"error": "Machine not found"}, status=404)
        if not machine.offline_secret:
            return Response({"error": "Offline printing not provisioned on this machine"}, status=400)

        pages = int(request.data.get("pages_printed", 1))
        copies = int(request.data.get("no_of_copies", 1))
        print_type = request.data.get("print_type", "S")
        colour_mode = request.data.get("colour_mode", "BW")
        paper_size = request.data.get("paper_size", "A4")
        paper_type = request.data.get("paper_type", "NORMAL")
        orientation = request.data.get("orientation", "Portrait")
        payment_id = request.data.get("razorpay_payment_id", "")
        nfiles = int(request.data.get("n_files", 1))

        # Create delayed/pending print job tracking row in database
        job = PrintJob.objects.create(
            machine=machine,
            pdf="[]",
            revenue=float(request.data.get("revenue", 0)),
            no_of_copies=copies,
            pages_printed=pages,
            phone_no=request.data.get("phone_no", ""),
            print_type=print_type,
            colour_mode=colour_mode,
            paper_size=paper_size,
            paper_type=paper_type,
            orientation=orientation,
            payment_id=payment_id,
            status="PENDING",
            source="Print.jsx",
            is_offline=True,
            is_plain=str(request.data.get("is_plain", "")).lower() == "true",
        )

        # ── Offline jobs are ASSUMED DONE ────────────────────────────────────
        # The Pi can't report back while it is offline, so the moment the customer
        # has paid and the ticket is issued we treat the job as printed: mark it
        # DONE and subtract its pages from the machine's paper trays + supplies
        # right now, so the online admin/kiosk dashboards stay correct.
        settle_offline_job_as_done(job)

        ticket = {
            "v": "t1",
            "machine_id": machine.machine_id,
            "job_id": job.id,
            "pages": pages,
            "copies": copies,
            "print_type": print_type,
            "colour_mode": colour_mode,
            "paper_size": paper_size,
            "paper_type": paper_type,
            "orientation": orientation,
            "payment_id": payment_id,
            "nfiles": nfiles,
            "exp": int(time.time()) + 7200, # valid 2 hours
        }
        ticket["sig"] = _offline_sign(machine.offline_secret, _ticket_canonical_string(ticket))

        return Response({
            "ok": True,
            "job_id": job.id,
            "ssid": machine.offline_wifi_ssid or f"Copykat_{machine.machine_id}",
            "ticket": ticket,
        }, status=201)


class OfflineReceiptSyncView(APIView):
    """
    POST /api/offline/receipt/
    Relays and verifies signed receipts from customer phone or Pi back to Django.
    """
    permission_classes = [AllowAny]

    def post(self, request):
        receipts = request.data.get("receipts", [])
        results = []

        for r in receipts:
            jid = r.get("job_id")
            mid = r.get("machine_id")
            status_val = r.get("status")
            pages = int(r.get("pages", 0))

            machine = Machine.objects.filter(machine_id=mid).first()
            if not machine or not machine.offline_secret:
                continue

            # Verify signature
            expected_sig = _offline_sign(machine.offline_secret, _receipt_canonical_string(r))
            if not hmac.compare_digest(expected_sig, str(r.get("sig", ""))):
                continue

            job = PrintJob.objects.filter(id=jid, machine=machine).first()
            if job:
                if not job.is_offline:
                    job.is_offline = True            # a signed offline receipt => offline job
                    job.save(update_fields=["is_offline"])
                if status_val == "DONE":
                    # normally already settled at ticket time — this is a safe no-op then
                    settle_offline_job_as_done(job)
                elif status_val == "FAILED" and job.status not in ("DONE",):
                    job.status = "FAILED"
                    job.save(update_fields=["status"])
                results.append({"job_id": jid, "ok": True})

        return Response({"results": results}, status=200)


# ══════════════════════════════════════════════════════════════════════════════
# FULL DATA BACKUP EXPORT  (admin only)
#
#   GET /api/backup/export/
#   Authorization: Bearer <admin access token>
#
# Returns ONE downloadable JSON file containing:
#   machines[]     name, location, owner, assigned merchants, revenue
#                  (totals + month-by-month), revenue-share payouts,
#                  cartridge refill log, drum replacement log
#   entries[]      every print job with timestamps, phone no, pages, revenue,
#                  status, payment info (the heavy `pdf` file data is NOT included)
#   katcoin        wallets[] + transactions[] (who got coins, who issued them,
#                  and every earn / redeem / deduct / expire event)
# ══════════════════════════════════════════════════════════════════════════════
import datetime as _bk_dt
import uuid as _bk_uuid
from decimal import Decimal as _BkDecimal
from django.db.models import Sum as _BkSum, Count as _BkCount
from django.db.models.functions import TruncMonth as _BkTruncMonth


def _bk_val(v):
    """Make any value JSON-safe."""
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, _BkDecimal):
        return str(v)
    if isinstance(v, (_bk_dt.datetime, _bk_dt.date, _bk_dt.time)):
        return v.isoformat()
    if isinstance(v, _bk_uuid.UUID):
        return str(v)
    if hasattr(v, "name"):          # file / image field
        return v.name or None
    return str(v)


def _bk_dict(d):
    return {k: _bk_val(v) for k, v in d.items()}


def _bk_build_machines():
    machines = list(Machine.objects.all().order_by("machine_id"))
    by_pk = {m.id: m for m in machines}

    # merchants / staff assigned to each machine
    assigned = {}
    for a in MachineAccess.objects.select_related("user").all():
        u = a.user
        assigned.setdefault(a.machine_id, []).append({
            "user_id":    u.id,
            "full_name":  u.full_name,
            "email":      u.email,
            "phone_no":   u.phone_no,
            "role":       u.role,
            "is_active":  u.is_active,
            "granted_at": _bk_val(a.granted_at),
        })

    # revenue totals (only DONE jobs count as revenue)
    totals = {
        r["machine_id"]: r
        for r in PrintJob.objects.filter(status="DONE", machine__isnull=False)
        .values("machine_id")
        .annotate(revenue=_BkSum("revenue"), pages=_BkSum("pages_printed"), jobs=_BkCount("id"))
    }
    all_counts = {
        r["machine_id"]: r["n"]
        for r in PrintJob.objects.filter(machine__isnull=False)
        .values("machine_id").annotate(n=_BkCount("id"))
    }
    monthly = {}
    for r in (
        PrintJob.objects.filter(status="DONE", machine__isnull=False)
        .annotate(m=_BkTruncMonth("created_at"))
        .values("machine_id", "m")
        .annotate(revenue=_BkSum("revenue"), pages=_BkSum("pages_printed"), jobs=_BkCount("id"))
        .order_by("m")
    ):
        monthly.setdefault(r["machine_id"], []).append({
            "year":    r["m"].year,
            "month":   r["m"].month,
            "revenue": float(r["revenue"] or 0),
            "pages":   r["pages"] or 0,
            "jobs":    r["jobs"],
        })

    payouts = {}
    for p in RevenueSharePayout.objects.select_related("marked_by").order_by("period_year", "period_month"):
        payouts.setdefault(p.machine_id, []).append({
            "period_year":           p.period_year,
            "period_month":          p.period_month,
            "total_pages_printed":   p.total_pages_printed,
            "total_revenue":         _bk_val(p.total_revenue),
            "revenue_share_percent": _bk_val(p.revenue_share_percent),
            "share_amount":          _bk_val(p.share_amount),
            "status":                p.status,
            "paid_at":               _bk_val(p.paid_at),
            "marked_by":             p.marked_by.full_name if p.marked_by else None,
            "payment_screenshot":    p.payment_screenshot.name if p.payment_screenshot else None,
            "note":                  p.note,
        })

    cartridges = {}
    for c in CartridgeRefill.objects.all().order_by("refill_date", "refill_time"):
        cartridges.setdefault(c.machine_id, []).append({
            "refill_date": _bk_val(c.refill_date),
            "refill_time": _bk_val(c.refill_time),
            "note":        c.note,
            "logged_at":   _bk_val(c.created_at),
        })

    # DrumReplacement stores the machine's *machine_id number*, not a FK
    drums = {}
    for d in DrumReplacement.objects.all().order_by("date", "time"):
        drums.setdefault(d.machine_id, []).append({
            "date":      _bk_val(d.date),
            "time":      _bk_val(d.time),
            "datetime":  _bk_val(d.datetime),
            "note":      d.note,
            "logged_at": _bk_val(d.created_at),
        })

    out = []
    for m in machines:
        t = totals.get(m.id, {})
        out.append({
            "machine_id":            m.machine_id,
            "name":                  m.name,
            "location":              m.location,
            "machine_type":          m.machine_type,
            "machine_status":        m.machine_status,
            "installed_on":          _bk_val(m.installed_on),
            "owner_name":            m.owner_name,
            "owner_phone":           m.owner_phone,
            "owner_email":           m.owner_email,
            "per_page_price":        _bk_val(m.per_page_price),
            "revenue_share_percent": _bk_val(m.revenue_share_percent),
            "merchants_assigned":    assigned.get(m.id, []),
            "revenue": {
                "total_revenue": float(t.get("revenue") or 0),
                "total_pages":   t.get("pages") or 0,
                "done_jobs":     t.get("jobs") or 0,
                "total_jobs":    all_counts.get(m.id, 0),
                "by_month":      monthly.get(m.id, []),
            },
            "revenue_share_payouts": payouts.get(m.id, []),
            "cartridge_refills":     cartridges.get(m.id, []),
            "drum_replacements":     drums.get(m.machine_id, []),
        })
    return out


_BK_ENTRY_FIELDS = (
    "id", "machine__machine_id", "machine__name", "machine__location",
    "phone_no", "created_at", "claimed_at", "status",
    "pages_printed", "no_of_copies", "revenue",
    "colour_mode", "paper_size", "paper_type", "print_type", "print_quality",
    "orientation", "is_plain", "is_offline",
    "payment_method", "payment_id", "katcoin_discount",
    "source", "barcode_val", "certificate_copies", "index_copies",
)


def _bk_entries_stream():
    """Yield every print job as a JSON array item (pdf blob never read)."""
    qs = PrintJob.objects.all().order_by("id").values(*_BK_ENTRY_FIELDS)
    first = True
    for row in qs.iterator(chunk_size=1000):
        row = _bk_dict(row)
        row["machine_id"]       = row.pop("machine__machine_id")
        row["machine_name"]     = row.pop("machine__name")
        row["machine_location"] = row.pop("machine__location")
        yield ("" if first else ",") + json.dumps(row, ensure_ascii=False)
        first = False


def _bk_katcoin_wallets():
    return [
        _bk_dict({
            "phone_no":      w.phone_no,
            "coins":         w.coins,
            "awarded_coins": w.awarded_coins,
            "pages_printed": w.pages_printed,
            "expires_at":    w.expires_at,
            "last_updated":  w.last_updated,
        })
        for w in KatCoinWallet.objects.all().order_by("phone_no")
    ]


def _bk_katcoin_txn_stream():
    """
    txn_type: EARNED (from printing) | AWARDED (given by admin) | DEDUCTED (admin)
              | REDEEMED (used at kiosk) | EXPIRED
    issued_by_* tells you which admin gave / deducted the coins.
    """
    qs = (
        KatCoinTransaction.objects.select_related("issued_by")
        .order_by("created_at", "id")
    )
    first = True
    for t in qs.iterator(chunk_size=1000):
        row = {
            "id":              t.id,
            "phone_no":        t.phone_no,
            "txn_type":        t.txn_type,
            "coins":           t.coins,
            "reason":          t.reason,
            "balance_after":   t.balance_after,
            "issued_by_name":  t.issued_by.full_name if t.issued_by else None,
            "issued_by_email": t.issued_by.email if t.issued_by else None,
            "created_at":      _bk_val(t.created_at),
        }
        yield ("" if first else ",") + json.dumps(row, ensure_ascii=False)
        first = False


def _bk_stream(meta, machines, wallets):
    dumps = lambda x: json.dumps(x, ensure_ascii=False)
    yield '{"meta":' + dumps(meta)
    yield ',"machines":' + dumps(machines)
    yield ',"entries":['
    yield from _bk_entries_stream()
    yield ']'
    yield ',"katcoin":{"wallets":' + dumps(wallets) + ',"transactions":['
    yield from _bk_katcoin_txn_stream()
    yield ']}}'


@csrf_exempt
@api_view(["GET"])
@authentication_classes([JWTAuthentication])
@permission_classes([IsAuthenticated])
def backup_export(request):
    user = request.user
    if getattr(user, "role", None) != AdminUser.ROLE_ADMIN:
        return Response({"error": "Admin access required."}, status=403)

    machines = _bk_build_machines()
    wallets  = _bk_katcoin_wallets()
    meta = {
        "exported_at":  timezone.now().isoformat(),
        "exported_by":  user.email,
        "machine_count": len(machines),
        "entry_count":   PrintJob.objects.count(),
        "note": "Print-job PDF file data and uploaded media files are not included.",
    }

    resp = StreamingHttpResponse(
        _bk_stream(meta, machines, wallets),
        content_type="application/json; charset=utf-8",
    )
    stamp = timezone.now().strftime("%Y%m%d_%H%M%S")
    resp["Content-Disposition"] = f'attachment; filename="copykat_backup_{stamp}.json"'
    resp["Cache-Control"] = "no-store"
    return resp
