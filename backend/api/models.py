import uuid
import bcrypt
import json
import os
import random
import string
from django.db import models
from django.core.exceptions import ValidationError
from django.utils import timezone
from datetime import timedelta, datetime, timezone as dt_timezone
from django.db import migrations, models
import django.utils.timezone

# ── Validators ────────────────────────────────────────────────────────────────

def validate_document(value):
    ext = os.path.splitext(value.name)[1].lower()
    if ext not in ['.pdf', '.png', '.jpg', '.jpeg']:
        raise ValidationError("Only PDF, PNG or JPG files are allowed.")


def validate_video(value):
    ext = os.path.splitext(value.name)[1].lower()
    if ext not in ['.mp4', '.mov', '.mkv', '.gif', '.jpg', '.png']:
        raise ValidationError("Invalid advertisement file type.")


# ── Choices ───────────────────────────────────────────────────────────────────

REPORT_CHOICES = [
    ("PG",  "Page"),
    ("INK", "Refill"),
    ("TE",  "Technical"),
    ("OK",  "Okay"),
]

MACHINE_STATUS_CHOICES = [
    ("WR", "Working"),
    ("SR", "Service"),
    ("AV", "Available"),
    ("PG",  "Pages Over"),   
    ("INK", "Ink Over"),    
]
PRINT_JOB_STATUS_CHOICES = [
    ("PENDING",  "Pending"),
    ("PRINTING", "Printing"),
    ("DONE",     "Done"),
    ("FAILED",   "Failed"),
    ("DELAY",    "Delay"),
    ("CANCELLED", "Cancelled"),
    ("HACKER",   "Hacker"),      # rejected by the Pi security gate (untrusted source / bad signature)
]

# ── NEW: Machine type choices ─────────────────────────────────────────────────
MACHINE_TYPE_CHOICES = [
    ("OWNER",     "Owner"),
    ("REVENUE",   "Revenue Sharing"),
    ("RENTING",   "Renting"),
    ("LEASE",     "Lease"),
    ("COMPANY",   "Company"),
]

ROLE_CHOICES = [
    ("admin",       "Admin"),
    ("operator",    "Operator"),
    ("maintenance", "Maintenance"),
    ("maintainer",  "Maintainer"),
    ("merchant",    "Merchant"),
]


# ── Supply yield constants (pages per unit) ───────────────────────────────────
SUPPLY_PAGES = {
    "CARTRIDGE_CHIP": 1400,   # pages per cartridge chip
    "INK_BOTTLE":      700,   # pages per ink bottle (standard refill yield)
    "PAPER_PACKET":    500,   # pages per ream / paper packet
    "DRUM_CHIP":     10000,   # pages per drum chip
    "DRUM_ROLLER":    None,   # optional spare — does NOT gate pages
}

SUPPLY_TYPE_CHOICES = [
    ("CARTRIDGE_CHIP", "Cartridge Chip"),
    ("INK_BOTTLE",     "Ink Bottle"),
    ("PAPER_PACKET",   "Paper Packet"),
    ("DRUM_CHIP",      "Drum Chip"),
    ("DRUM_ROLLER",    "Drum Roller"),
]

# ── Tray ↔ paper assignment (printers with a Main tray + a Bypass tray) ───────
# Which paper is physically loaded in each tray. A print job asks for a paper
# (A4 / A3 normal / A3 cartridge) and the backend resolves it to the tray that
# holds it (see resolve_input_slot in views.py). NONE = tray empty / unused.
TRAY_PAPER_CHOICES = [
    ("A4",          "A4 paper"),
    ("A3_NORMAL",   "A3 normal paper"),
    ("A3_CARTRIDGE", "A3 cartridge paper"),
    ("NONE",        "Empty / not used"),
]

# ── Helpers ───────────────────────────────────────────────────────────────────

def generate_otp():
    """Return a random 4-digit numeric OTP string."""
    return ''.join(random.choices(string.digits, k=4))


# ── Models ────────────────────────────────────────────────────────────────────

class Machine(models.Model):
    machine_id         = models.IntegerField(unique=True)
    token              = models.CharField(max_length=255, default='default_token')
    machine_status     = models.CharField(max_length=3, choices=MACHINE_STATUS_CHOICES, default="AV")
    machine_report     = models.CharField(max_length=3, choices=REPORT_CHOICES, default="OK")
    pages_left         = models.IntegerField(null=True, blank=True)
    pages_init         = models.IntegerField(null=True, blank=True)
    pages_init_pending = models.BooleanField(default=False)

    # ── Paper stock split: B&W vs Colour ─────────────────────────────────────
    # The Pi engine (Try3.py) only knows ONE counter (`pages_left`) and subtracts
    # every job from it. These fields let the dashboards show how much of that
    # stock is B&W paper and how much is Colour paper. They are deducted on the
    # server when a job reaches DONE (see deduct_pages_from_machine), by the
    # job's colour_mode. NULL = split not configured -> kiosk shows legacy bars.
    # The admin screen keeps: pages_left == bw_pages_left + colour_pages_left.
    bw_pages_left       = models.IntegerField(null=True, blank=True)
    colour_pages_left   = models.IntegerField(null=True, blank=True)
    bw_max_capacity     = models.IntegerField(default=250)

    # "One printer only" machines: a single printer handles A4 and A3, B&W and
    # Colour, so all paper is A3 stock and A4 availability = A3 normal x 2.
    single_printer_mode = models.BooleanField(default=False)
    colour_max_capacity = models.IntegerField(default=250)

    # ── NEW: Display name and machine type ────────────────────────────────────
    name               = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Human-readable name for this machine (e.g. 'SVIT College Lobby')"
    )
    machine_type       = models.CharField(
        max_length=10, choices=MACHINE_TYPE_CHOICES, default="OWNER",
        help_text="Business model / ownership type"
    )
    location           = models.CharField(
        max_length=500, blank=True, default="",
        help_text="Physical location or address"
    )
    installed_on       = models.DateField(null=True, blank=True, help_text="Installation date")

    # ── ADD THESE MERCHANT FIELDS ──────────────────────────────────────────
    owner_name   = models.CharField(max_length=255, blank=True, default="")
    owner_phone  = models.CharField(max_length=20,  blank=True, default="")
    owner_email  = models.EmailField(blank=True, default="")
    per_page_price = models.DecimalField(max_digits=6, decimal_places=2, default=2.00)

    revenue_share_percent = models.DecimalField(
        max_digits=5, decimal_places=2, default=70.00,
        help_text="Percentage of net revenue (after gateway fees) paid to the merchant on REVENUE-sharing machines."
    )
    icon = models.ImageField(upload_to='machine_icons/', null=True, blank=True)
    icon = models.ImageField(upload_to='machine_icons/', null=True, blank=True)
    cartridge_limit = models.IntegerField(default=1400)
    drum_limit = models.IntegerField(default=10000)
    max_capacity = models.IntegerField(
        default=250,
        help_text="Paper tray capacity (pages) — used as the 100% mark for the kiosk's paper-availability bar."
    )

    # ── Print capability flags (admin-controlled, off by default) ─────────────
    double_side_enabled = models.BooleanField(
        default=False,
        help_text="Allow customers to select double-side printing at the kiosk."
    )
    double_side_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=3.00,
        help_text="Price per page for double-side printing (A4)."
    )

    a3_enabled = models.BooleanField(
        default=False,
        help_text="Allow customers to select A3 paper size at the kiosk."
    )
    a3_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=5.00,
        help_text="Price per page for A3 paper size (single-side)."
    )

    # A3 double-side is priced independently of (a3_price + double_side_price) —
    # same pattern as a3_colour_price below. Used only when a3_enabled and
    # double_side_enabled are both True and the customer selects A3 + Duplex.
    a3_double_side_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=8.00,
        help_text="Price per page for double-side printing on A3 paper."
    )

    # ── A3 paper tray tracking ─────────────────────────────────────────────
    # `pages_left` / `max_capacity` above track the A4 tray. On machines that
    # also load A3 paper, these mirror fields track the A3 tray separately —
    # a print job's `paper_size` decides which counter gets decremented.
    a3_pages_left = models.IntegerField(
        null=True, blank=True,
        help_text="Pages remaining in the A3 tray. Only meaningful when a3_enabled=True."
    )
    a3_max_capacity = models.IntegerField(
        default=250,
        help_text="A3 paper tray capacity (pages) — used as the 100% mark for the "
                  "kiosk's A3 paper-availability bar."
    )

    # ── A3 cartridge-paper tray (third tray) ───────────────────────────────
    # Machines with A3 + Colour load a separate A3 cartridge-paper tray.
    # A3 COLOUR jobs draw from it; A3 B&W jobs keep using a3_pages_left.
    # NULL = tray not configured -> A3 colour jobs fall back to a3_pages_left.
    a3_cartridge_pages_left = models.IntegerField(
        null=True, blank=True,
        help_text="Pages remaining in the A3 cartridge-paper tray."
    )
    a3_cartridge_max_capacity = models.IntegerField(
        default=250,
        help_text="A3 cartridge-paper tray capacity (pages) — 100% mark for the kiosk bar."
    )

    # ── Plain (blank) paper sales ────────────────────────────────────────────
    # Kiosk customers can buy blank sheets straight from a tray: "A4 Plain",
    # "A3 Plain" (normal A3 tray) or "A3 Cartridge Plain" (cartridge-paper
    # tray). Each has its own admin-set per-sheet price. Sheets are deducted
    # from the matching tray when the job finishes (see deduct_pages_from_machine).
    plain_paper_enabled = models.BooleanField(
        default=False,
        help_text="Show the 'Plain Paper' buttons (A4 / A3 / A3 cartridge blank sheets) on the kiosk."
    )
    plain_a4_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=1.00,
        help_text="Price per blank A4 sheet (drawn from the A4 tray)."
    )
    plain_a3_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=3.00,
        help_text="Price per blank A3 (normal paper) sheet (drawn from the A3 tray)."
    )
    plain_a3_cartridge_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=5.00,
        help_text="Price per blank A3 cartridge-paper sheet (drawn from the A3 cartridge tray)."
    )
    # Per-type on/off switches. plain_paper_enabled is the master switch; these let
    # the admin stop selling ONE type (e.g. only A4 plain) without touching the others.
    plain_a4_enabled = models.BooleanField(
        default=True,
        help_text="Sell plain (blank) A4 sheets. Only applies when plain_paper_enabled is on."
    )
    plain_a3_enabled = models.BooleanField(
        default=True,
        help_text="Sell plain (blank) A3 normal-paper sheets. Only applies when plain_paper_enabled is on."
    )
    plain_a3_cartridge_enabled = models.BooleanField(
        default=True,
        help_text="Sell plain (blank) A3 cartridge-paper sheets. Only applies when plain_paper_enabled is on."
    )

    # ── Printer tray assignment (e.g. Brother HL-T4000: Main + ByPassTray) ──
    # Defaults reproduce the old hardcoded behaviour: A3 in Main, A4 in Bypass.
    main_tray_paper = models.CharField(
        max_length=12, choices=TRAY_PAPER_CHOICES, default="A3_NORMAL",
        help_text="Paper loaded in the printer's MAIN tray (CUPS InputSlot 'Main')."
    )
    bypass_tray_paper = models.CharField(
        max_length=12, choices=TRAY_PAPER_CHOICES, default="A4",
        help_text="Paper loaded in the printer's BYPASS tray (CUPS InputSlot 'ByPassTray')."
    )

    colour_enabled = models.BooleanField(
        default=False,
        help_text="Allow customers to select colour printing at the kiosk."
    )
    colour_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=10.00,
        help_text="Price per page for colour printing (A4)."
    )

    # Colour print quality. "Normal" is the default; "High" adds this flat
    # surcharge on top of the colour rate for every billed unit (page, or sheet
    # when double-sided) and makes the Pi send `-o cupsPrintQuality=High`.
    colour_high_quality_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=5.00,
        help_text="Extra ₹ per page (₹ per sheet when double-sided) added to the "
                  "colour rate when the customer picks High print quality.",
    )

    # A3 + colour is priced independently of (a3_price + colour_price) —
    # merchants often want a distinct combo rate rather than an additive one.
    a3_colour_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=15.00,
        help_text="Price per page for colour printing on A3 paper. Used only "
                  "when both a3_enabled and colour_enabled are True and the "
                  "customer selects A3 + Colour."
    )

    # Colour + double-side (duplex) has its own rate too — it is NOT
    # colour_price / a3_colour_price re-used, and NOT double_side_price stacked
    # on top. Billed per SHEET (one sheet = two pages), same as the B&W
    # double-side rates (double_side_price / a3_double_side_price).
    colour_double_side_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=16.00,
        help_text="Price per sheet for colour double-side printing on A4. Used "
                  "only when both colour_enabled and double_side_enabled are "
                  "True and the customer selects A4 + Colour + Double-Side."
    )
    a3_colour_double_side_price = models.DecimalField(
        max_digits=6, decimal_places=2, default=24.00,
        help_text="Price per sheet for colour double-side printing on A3. Used "
                  "only when a3_enabled, colour_enabled and double_side_enabled "
                  "are all True and the customer selects A3 + Colour + Double-Side."
    )

    # ── Print layout capability flags ────────────────────────────────────────
    pages_per_sheet_enabled = models.BooleanField(
        default=False,
        help_text="Allow customers to select Pages per Sheet (1, 2-in-1, 4-in-1)."
    )

    orientation_enabled = models.BooleanField(
        default=True,
        help_text="Allow customers to select Portrait/Landscape orientation."
    )

    # ── "Coming soon" teaser (Pages per Sheet upsell) ─────────────────────────
    coming_soon_banner_enabled = models.BooleanField(
        default=True,
        help_text="When Pages per Sheet is OFF for this machine, show an "
                  "animated 'new feature coming soon' teaser in its place on "
                  "the kiosk. On by default so every machine advertises the "
                  "upcoming feature until an admin turns it off."
    )

    # ── Garba Night pass popup ────────────────────────────────────────────────
    garba_popup_enabled = models.BooleanField(
        default=False,
        help_text="When enabled, the kiosk shows a popup promoting Garba Night "
                  "passes on this machine."
    )

    # ── Visible on the public "Start Printing" machine picker ────────────────
    show_on_start_screen = models.BooleanField(
        default=True,
        help_text="When enabled, this machine appears as a selectable option on "
                  "the public 'Start Printing' machine picker (App.jsx). Turn this "
                  "off for machines that are offline, decommissioned, or not yet "
                  "ready for public use."
    )

    # ── Final (pre-payment) print preview ─────────────────────────────────────
    final_preview_enabled = models.BooleanField(
        default=True,
        help_text="When enabled, the kiosk shows the merged/configured print "
                  "PDF for a final review after 'Pay' is pressed and before "
                  "Razorpay is opened. When disabled, payment starts "
                  "immediately, skipping that review step."
    )

    # ── Print density (lighter / ink-saving prints) ───────────────────────────
    print_density_enabled = models.BooleanField(
        default=False,
        help_text="When enabled, the kiosk shows a 'Print Density' slider so the "
                  "customer can print lighter (ink-saving) output. Off by default "
                  "- only machines where the admin turns this on get the control."
    )

    # ── Book (saddle-stitch booklet) printing ─────────────────────────────────
    book_enabled = models.BooleanField(
        default=False,
        help_text="When enabled, the kiosk shows the '📖 Book' option (pages are "
                  "re-ordered so the printed sheets fold and staple into a book) "
                  "on this machine. Off by default - only machines where the "
                  "admin turns this on get the option."
    )

    # ── Print job chunking ────────────────────────────────────────────────────
    pdf_chunk_size = models.PositiveIntegerField(
        default=50,
        help_text="Large print jobs are split into sequential PDF chunks of this "
                  "many pages each before upload/printing (e.g. 100 pages with a "
                  "chunk size of 50 becomes chunk 1 = pages 1–50, chunk 2 = pages "
                  "51–100), always sent and printed in page order."
    )

    # ── Admin-only: free printing (skips payment gateway) ──────────────────
    free_print_enabled = models.BooleanField(
        default=False,
        help_text="Admin-only. When enabled, the kiosk skips the payment gateway "
                  "entirely on this machine and customers print for free. The "
                  "computed price is still recorded as the job's revenue for "
                  "reporting purposes — only the payment step is skipped."
    )

    # ── Per-machine Razorpay payment gateway (optional override) ─────────────
    razorpay_key_id = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Machine-specific Razorpay Key ID (rzp_live_... / rzp_test_...). "
                  "Leave blank to use the default gateway from settings."
    )
    razorpay_key_secret = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Machine-specific Razorpay Key Secret. "
                  "Leave blank to use the default gateway from settings."
    )

    # ── Offline Printing & Wi-Fi Hotspot ──────────────────────────────────────
    offline_secret = models.CharField(
        max_length=255, blank=True, default="",
        help_text="HMAC secret shared between server and Pi for offline tickets & receipts."
    )
    offline_wifi_ssid = models.CharField(
        max_length=64, blank=True, default="",
        help_text="SSID broadcast by the Raspberry Pi when in offline hotspot mode."
    )
    offline_print_enabled = models.BooleanField(
        default=True,
        help_text="Allow customers to switch to local Wi-Fi offline printing when internet is down."
    )
    offline_forced = models.BooleanField(
        default=False,
        help_text="Admin override: forces the machine into offline hotspot mode even if internet works."
    )
    last_seen = models.DateTimeField(
        null=True, blank=True,
        help_text="Last timestamp received from the machine's offline heartbeat."
    )
    

    @property
    def is_online(self):
        if not self.last_seen:
            return False
        return (timezone.now() - self.last_seen).total_seconds() < 90

    @property
    def offline_provisioned(self):
        return bool(self.offline_secret)

    def __str__(self):
        label = self.name if self.name else f"Machine {self.machine_id}"
        return label


class PrintJob(models.Model):
    machine       = models.ForeignKey(
        Machine, on_delete=models.CASCADE,
        related_name="print_jobs", null=True, blank=True
    )
    pdf           = models.TextField(null=True, blank=True)
    barcode_val   = models.CharField(max_length=50, null=True, blank=True)
    revenue       = models.FloatField(null=True, blank=True)
    no_of_copies  = models.IntegerField(null=True, blank=True)
    pages_printed = models.IntegerField(null=True, blank=True)
    phone_no = models.CharField(max_length=50, null=True, blank=True)
    print_type    = models.CharField(max_length=2, default="S")
    colour_mode   = models.CharField(
        max_length=6,
        choices=[("BW", "Black & White"), ("COLOUR", "Colour")],
        default="BW",
        help_text="BW = black & white; COLOUR = colour printing",
    )
    # Print quality — only ever HIGH for colour jobs. B&W is always NORMAL.
    # The Pi turns HIGH into `lp -o cupsPrintQuality=High` for this job only.
    print_quality = models.CharField(
        max_length=6,
        choices=[("NORMAL", "Normal"), ("HIGH", "High")],
        default="NORMAL",
        help_text="NORMAL or HIGH (colour jobs only). HIGH costs "
                  "Machine.colour_high_quality_price extra.",
    )
    paper_size    = models.CharField(
        max_length=2,
        choices=[("A4", "A4"), ("A3", "A3")],
        default="A4",
        help_text="A4 or A3 — sent by the frontend, consumed by the Pi print engine.",
    )
    # Which A3 tray the sheets come from. Only meaningful when the job prints on
    # A3 (a real A3 job, or A4 colour auto-imposed onto A3). NORMAL -> a3_pages_left,
    # CARTRIDGE -> a3_cartridge_pages_left.
    paper_type    = models.CharField(
        max_length=9,
        choices=[("NORMAL", "Normal"), ("CARTRIDGE", "Cartridge")],
        default="NORMAL",
        help_text="A3 tray used by this job: NORMAL paper or CARTRIDGE paper.",
    )
    is_plain      = models.BooleanField(
        default=False,
        help_text="True for 'plain paper' jobs — blank sheets sold at the kiosk. "
                  "Priced from the machine's plain_* prices, not per-page print prices.",
    )
    orientation   = models.CharField(
        max_length=9,
        choices=[("Portrait", "Portrait"), ("Landscape", "Landscape")],
        default="Portrait",
        help_text="Sent by the frontend (rotation is also already baked into the PDF "
                  "page content itself). Stored here so the Pi print engine can apply "
                  "an explicit driver-level orientation for non-PDF/single-image jobs.",
    )
    status        = models.CharField(
        max_length=10, choices=PRINT_JOB_STATUS_CHOICES, default="PENDING"
    )
    otp           = models.CharField(max_length=4, null=True, blank=True)
    created_at    = models.DateTimeField(auto_now_add=True)
    # When the Pi last claimed / heart-beat this job (PENDING -> PRINTING).
    # The stale-PRINTING reset keys off this, NOT created_at.
    claimed_at    = models.DateTimeField(null=True, blank=True)

    # ── Payment verification (used by the Pi print engine before spooling) ───
    PAYMENT_METHOD_CHOICES = [
        ("RAZORPAY",   "Razorpay"),           # real gateway payment — price gets verified on the Pi
        ("KATCOIN",    "KatCoin (full)"),     # fully covered by KatCoin balance — Pi skips verification
        ("ADMIN_FREE", "Admin Free Print"),   # admin free_print_enabled — Pi skips verification
        ("DEV_TEST",   "Dev/Test Bypass"),    # DEV_MODE upload — Pi skips verification
        ("STORED_DOC", "Stored Document"),    # index/certificate — priced per-document, not per-page
        ("TEST_PAGE",  "Test Page"),          # admin-triggered test print
    ]
    payment_method = models.CharField(
        max_length=20, choices=PAYMENT_METHOD_CHOICES, default="RAZORPAY",
        help_text="How this job's price was settled. Only RAZORPAY jobs go through "
                  "the Pi's per-page price verification before printing.",
    )
    payment_id = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Razorpay payment id, or a synthetic id (KATCOIN_FREE_..., "
                  "ADMIN_FREE_..., DEV_TEST_...) for non-gateway jobs.",
    )
    katcoin_discount = models.FloatField(
        default=0,
        help_text="₹ amount knocked off this job's price by a partial KatCoin "
                  "redemption (job still went through Razorpay for the remainder). "
                  "The Pi subtracts this from its own calculated price before comparing.",
    )

    # ── Upload source (checked by the Pi security gate in Security.py) ───────
    # Which frontend component created this job: "first.jsx", "Print.jsx" or
    # "Admin.jsx". Blank = unknown, which the Pi treats as untrusted.
    source = models.CharField(
        max_length=50, blank=True, default="",
        help_text="Frontend component that created this job (first.jsx / Print.jsx / "
                  "Admin.jsx). The Pi rejects jobs whose source is not on its allowlist.",
    )

    # ── Index / Certificate printed together with this document (admin) ──────
    # They are attached to THIS job (extra files in `pdf`) instead of becoming
    # separate job rows, so job counts / revenue / pages in audits stay true.
    # Shown on the dashboard as a signal like "C1 I2".
    certificate_copies = models.PositiveIntegerField(
        default=0, help_text="Certificate copies printed along with this job (shown as C#).")
    index_copies = models.PositiveIntegerField(
        default=0, help_text="Index copies printed along with this job (shown as I#).")

    # ── Offline mode ─────────────────────────────────────────────────────────
    # True when the customer paid online but the file was sent to the Pi over
    # its offline Wi-Fi hotspot (ticket issued by OfflineTicketView).  The admin
    # and kiosk dashboards show an "OFFLINE MODE" badge for these jobs.
    is_offline = models.BooleanField(
        default=False, db_index=True,
        help_text="Job was printed through the machine's offline Wi-Fi hotspot.")

    class Meta:
        # Every dashboard query filters PrintJob by machine and then sorts /
        # filters by id, status or created_at. Without these the DB scans the
        # whole table (including the big `pdf` text column) for each machine.
        indexes = [
            models.Index(fields=["machine", "-id"],        name="pj_machine_id_idx"),
            models.Index(fields=["machine", "status"],     name="pj_machine_status_idx"),
            models.Index(fields=["machine", "created_at"], name="pj_machine_created_idx"),
        ]

    def get_files(self):
        if not self.pdf:
            return []
        try:
            result = json.loads(self.pdf)
            if isinstance(result, list):
                return result
            return [result]
        except (json.JSONDecodeError, ValueError):
            return [self.pdf]

    def __str__(self):
        mid = self.machine.machine_id if self.machine else "—"
        return f"PrintJob #{self.id} | Machine {mid} | {self.status}"


class Advertisement(models.Model):
    machine     = models.ForeignKey(Machine, on_delete=models.CASCADE, null=True, blank=True)
    is_global   = models.BooleanField(default=False)
    video       = models.FileField(
        upload_to='Ads/', validators=[validate_video], null=True, blank=True
    )
    uploaded_on = models.DateTimeField(auto_now=True)

    def __str__(self):
        if self.is_global:
            return "Default Ad (all machines without a custom ad)"
        mid = self.machine.machine_id if self.machine else "—"
        return f"Custom Ad for Machine {mid}"


class GarbaPass(models.Model):
    """
    One purchasable Garba Night pass (one row per ground/event). Multiple
    passes can be live at once and are shown together on the /garba page,
    BookMyShow-style. Per-machine opt-in for the promo popup is handled
    entirely on the frontend (React state) — this model only holds the
    shared pass content (image, price, ground info, links).
    """
    is_active = models.BooleanField(
        default=False,
        help_text="When off, this pass is hidden from the public /garba page "
                  "and popup, even if other passes are active."
    )
    order = models.PositiveIntegerField(
        default=0,
        help_text="Lower numbers are shown first on the passes page."
    )
    title = models.CharField(max_length=255, blank=True, default="Garba Night Passes")
    pass_image = models.ImageField(
        upload_to='garba/passes/', null=True, blank=True,
        help_text="Main pass artwork shown in the popup and on the passes page."
    )
    ground_name = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Name of the venue/ground hosting the event."
    )
    description = models.TextField(
        blank=True, default="",
        help_text="Info about the ground/event shown when the pass card is expanded."
    )
    location_url = models.URLField(
        max_length=1000, blank=True, default="",
        help_text="Google Maps link opened by the 'Get Location' button."
    )
    original_price = models.DecimalField(
        max_digits=8, decimal_places=2, default=0,
        help_text="Struck-through 'was' price shown next to the discounted price."
    )
    discounted_price = models.DecimalField(
        max_digits=8, decimal_places=2, default=0,
        help_text="Actual selling price shown prominently."
    )
    google_form_url = models.URLField(
        max_length=1000, blank=True, default="",
        help_text="Google Form link customers are redirected to when they tap the pass box to buy."
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["order", "-id"]

    def __str__(self):
        return self.title or f"Garba Pass #{self.pk}"


class GarbaGroundImage(models.Model):
    """Extra ground/venue photos shown when a customer expands a pass card."""
    garba_pass  = models.ForeignKey(GarbaPass, on_delete=models.CASCADE, related_name="ground_images")
    image       = models.ImageField(upload_to='garba/ground/')
    order       = models.PositiveIntegerField(default=0)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["order", "id"]

    def __str__(self):
        return f"Ground image #{self.id} for {self.garba_pass}"


class GarbaBanner(models.Model):
    """
    Auto-sliding promo banner image shown at the top of the /garba page,
    above the row of passes (independent of any single pass — used for
    general event/sponsor artwork).
    """
    image       = models.ImageField(upload_to='garba/banners/')
    link_url    = models.URLField(
        max_length=1000, blank=True, default="",
        help_text="Optional — opened in a new tab when the banner is tapped."
    )
    order       = models.PositiveIntegerField(default=0, help_text="Lower numbers show first.")
    is_active   = models.BooleanField(default=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["order", "id"]

    def __str__(self):
        return f"Garba banner #{self.id}"


def _event_upload_path(folder):
    """Random filenames so uploaded Aadhar / payment files can't be guessed from a URL."""
    def _path(instance, filename):
        ext = os.path.splitext(filename)[1].lower()
        return f"event_registrations/{folder}/{uuid.uuid4().hex}{ext}"
    return _path


def event_aadhar_path(instance, filename):
    return _event_upload_path("aadhar")(instance, filename)


def event_payment_path(instance, filename):
    return _event_upload_path("payments")(instance, filename)


EVENT_REG_STATUS_CHOICES = [
    ("PENDING",  "Pending verification"),
    ("VERIFIED", "Payment verified"),
    ("REJECTED", "Rejected"),
]


class EventRegistration(models.Model):
    """
    One ticket purchase for an event (e.g. "Ratri After Navratri" with
    Gandhinagar University). Created by the public registration page; the
    buyer uploads their Aadhar (entry verification) and a screenshot of their
    UPI payment, which the admin checks from the Garba tab.
    """
    event            = models.CharField(max_length=100, default="ratri-after-navratri", db_index=True)
    full_name        = models.CharField(max_length=255)
    phone_no         = models.CharField(max_length=15, blank=True, default="", db_index=True)  # buyer's 10-digit mobile
    institute        = models.CharField(max_length=255)
    vehicle_type     = models.CharField(max_length=50)
    guest_count      = models.PositiveIntegerField(default=0)
    guest_names      = models.JSONField(default=list, blank=True)
    discount_mode    = models.CharField(max_length=10, default="KATCOINS")  # KATCOINS | CASH
    ticket_price     = models.DecimalField(max_digits=8, decimal_places=2, default=0)
    copykat_discount = models.DecimalField(max_digits=8, decimal_places=2, default=0)
    amount_payable   = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    aadhar           = models.FileField(upload_to=event_aadhar_path)
    payment_method   = models.CharField(max_length=20, default="UPI")
    payment_screenshot = models.FileField(upload_to=event_payment_path, null=True, blank=True)
    status           = models.CharField(max_length=10, choices=EVENT_REG_STATUS_CHOICES, default="PENDING", db_index=True)
    admin_note       = models.TextField(blank=True, default="")
    verified_at      = models.DateTimeField(null=True, blank=True)
    created_at       = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    @property
    def tickets(self):
        return 1 + (self.guest_count or 0)

    def __str__(self):
        return f"{self.full_name} — {self.event} ({self.status})"


KATCOIN_CUTOFF_DATE = datetime(2026, 3, 12, tzinfo=dt_timezone.utc)
PAGES_PER_COIN = 15
COIN_EXPIRY_DAYS = 7

class KatCoinWallet(models.Model):
    phone_no       = models.CharField(max_length=15, unique=True)
    coins          = models.IntegerField(default=0)
    awarded_coins  = models.IntegerField(default=0)
    pages_printed  = models.IntegerField(default=0)
    expires_at     = models.DateTimeField(null=True, blank=True)
    last_updated   = models.DateTimeField(auto_now=True)

    def total_coins(self):
        self.expire_if_needed()
        return self.coins + self.awarded_coins

    def is_expired(self):
        if self.expires_at is None:
            return True
        return timezone.now() > self.expires_at

    def expire_if_needed(self):
        if self.coins > 0 and self.is_expired():
            expired_amount = self.coins
            self.coins = 0
            self.expires_at = None
            self.save(update_fields=["coins", "expires_at"])
            KatCoinTransaction.objects.create(
                phone_no=self.phone_no,
                txn_type=KatCoinTransaction.EXPIRED,
                coins=expired_amount,
                reason="Earned coins expired",
                balance_after=self.coins + self.awarded_coins,
            )

    def add_coins(self, pages):
        self.expire_if_needed()
        new_coins = pages // PAGES_PER_COIN
        if new_coins > 0:
            self.coins += new_coins
            self.pages_printed += pages
            self.expires_at = timezone.now() + timedelta(days=COIN_EXPIRY_DAYS)
            self.save(update_fields=["coins", "pages_printed", "expires_at"])
            KatCoinTransaction.objects.create(
                phone_no=self.phone_no,
                txn_type=KatCoinTransaction.EARNED,
                coins=new_coins,
                reason=f"Printed {pages} page(s)",
                balance_after=self.coins + self.awarded_coins,
            )
        else:
            self.pages_printed += pages
            self.save(update_fields=["pages_printed"])

    def redeem_coins(self, coins_to_use):
        self.expire_if_needed()
        total = self.coins + self.awarded_coins
        if total < coins_to_use:
            return False
        from_awarded = min(self.awarded_coins, coins_to_use)
        self.awarded_coins -= from_awarded
        remainder = coins_to_use - from_awarded
        self.coins -= remainder
        self.save(update_fields=["coins", "awarded_coins"])
        KatCoinTransaction.objects.create(
            phone_no=self.phone_no,
            txn_type=KatCoinTransaction.REDEEMED,
            coins=coins_to_use,
            reason="Redeemed at kiosk for free page(s)",
            balance_after=self.coins + self.awarded_coins,
        )
        return True

    def __str__(self):
        return f"{self.phone_no} — {self.coins} earned + {self.awarded_coins} awarded KatCoins"


class KatCoinTransaction(models.Model):
    """
    Full audit trail for a wallet's KatCoin activity. KatCoinWallet only ever
    holds the current running totals — this table is what lets the admin
    dashboard show a per-customer history: how many coins were given, when,
    by whom (for admin-issued awards/deductions), and when coins were used
    or expired.
    """
    EARNED   = "EARNED"
    AWARDED  = "AWARDED"
    DEDUCTED = "DEDUCTED"
    REDEEMED = "REDEEMED"
    EXPIRED  = "EXPIRED"
    TYPE_CHOICES = [
        (EARNED,   "Earned from printing"),
        (AWARDED,  "Awarded by admin"),
        (DEDUCTED, "Deducted by admin"),
        (REDEEMED, "Redeemed at kiosk"),
        (EXPIRED,  "Expired"),
    ]

    phone_no      = models.CharField(max_length=15, db_index=True)
    txn_type      = models.CharField(max_length=10, choices=TYPE_CHOICES)
    coins         = models.IntegerField(help_text="Always positive — the size of the change. Direction comes from txn_type.")
    reason        = models.CharField(max_length=255, blank=True, default="")
    issued_by     = models.ForeignKey(
        "AdminUser", null=True, blank=True, on_delete=models.SET_NULL,
        related_name="katcoin_transactions",
        help_text="Which admin issued this — blank for automatic earn/redeem/expiry events.",
    )
    balance_after = models.IntegerField(default=0, help_text="Wallet's total_coins right after this transaction.")
    created_at    = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.phone_no} — {self.txn_type} {self.coins} coins"


class CartridgeRefill(models.Model):
    machine     = models.ForeignKey(Machine, on_delete=models.CASCADE, related_name="refills")
    refill_date = models.DateField()
    refill_time = models.TimeField(null=True, blank=True)
    note        = models.CharField(max_length=255, blank=True, default="")
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-refill_date", "-refill_time"]

    def __str__(self):
        return f"Machine {self.machine.machine_id} refill on {self.refill_date}"


REVENUE_PAYOUT_STATUS_CHOICES = [
    ("PENDING",    "Yet to be Sanctioned"),
    ("SANCTIONED", "Sanctioned"),
]


class RevenueSharePayout(models.Model):
    """
    One row per REVENUE-sharing machine per calendar month. Holds a snapshot
    of that month's pages/revenue/share so numbers on an already-issued
    invoice don't drift if prices or the share % change later — the snapshot
    is only recomputed from PrintJob data while status is still PENDING;
    once marked SANCTIONED, the row is frozen.
    """
    machine = models.ForeignKey(
        Machine, on_delete=models.CASCADE, related_name="revenue_payouts"
    )
    period_year  = models.PositiveIntegerField()
    period_month = models.PositiveSmallIntegerField(help_text="1–12")

    total_pages_printed = models.PositiveIntegerField(default=0)
    total_revenue = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    revenue_share_percent = models.DecimalField(
        max_digits=5, decimal_places=2,
        help_text="Snapshot of Machine.revenue_share_percent at the time this row was last computed.",
    )
    share_amount = models.DecimalField(
        max_digits=10, decimal_places=2, default=0,
        help_text="total_revenue × revenue_share_percent / 100 — the amount owed to the merchant.",
    )

    status = models.CharField(
        max_length=12, choices=REVENUE_PAYOUT_STATUS_CHOICES, default="PENDING"
    )
    payment_screenshot = models.ImageField(
        upload_to="revenue_payout_proofs/", null=True, blank=True,
        help_text="Proof-of-payment screenshot uploaded by the admin when marking this month sanctioned.",
    )
    paid_at = models.DateTimeField(null=True, blank=True)
    marked_by = models.ForeignKey(
        "AdminUser", null=True, blank=True, on_delete=models.SET_NULL,
        related_name="revenue_payouts_marked",
    )
    note = models.CharField(max_length=255, blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("machine", "period_year", "period_month")
        ordering = ["-period_year", "-period_month"]
        verbose_name = "Revenue Share Payout"
        verbose_name_plural = "Revenue Share Payouts"

    def __str__(self):
        return f"Machine {self.machine.machine_id} — {self.period_month:02d}/{self.period_year} — {self.status}"


def validate_stored_document(value):
    ext = os.path.splitext(value.name)[1].lower()
    if ext not in ['.pdf', '.png', '.jpg', '.jpeg']:
        raise ValidationError("Only PDF, PNG or JPG files are allowed.")


class StoredDocument(models.Model):
    DOC_TYPE_CHOICES = [
        ("INDEX",       "Index"),
        ("CERTIFICATE", "Certificate"),
        ("TEST_PAGE",   "Test Page"),   # ← add this
    ]
    doc_type    = models.CharField(max_length=20, choices=DOC_TYPE_CHOICES)
    name        = models.CharField(max_length=255)
    file        = models.FileField(upload_to="stored_docs/", validators=[validate_stored_document])
    price       = models.FloatField(default=1.75)
    page_count  = models.IntegerField(default=1)          # ← ADD THIS
    uploaded_on = models.DateTimeField(auto_now_add=True)
    machine     = models.ForeignKey(
        "Machine", on_delete=models.CASCADE,
        null=True, blank=True, related_name="stored_documents",
    )

    class Meta:
        ordering = ["doc_type", "name"]

    def __str__(self):
        machine_tag = f" (Machine {self.machine.machine_id})" if self.machine else " (Global)"
        return f"{self.get_doc_type_display()} — {self.name}{machine_tag}"


class BundleRule(models.Model):
    """
    Example: if user orders INDEX qty>=2 → charge 10 flat
             if user orders INDEX>=1 AND CERTIFICATE>=1 → charge 3 flat
    """
    machine      = models.ForeignKey(
        Machine, on_delete=models.CASCADE, related_name="bundle_rules"
    )
    name         = models.CharField(max_length=255, help_text="e.g. 'Double Index Deal'")
    flat_price   = models.FloatField(help_text="Total charge when this bundle matches")
    is_active    = models.BooleanField(default=True)
    created_at   = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} → ₹{self.flat_price}"


class BundleRuleCondition(models.Model):
    """Each row = one condition that must ALL be true for the bundle to apply."""
    bundle       = models.ForeignKey(BundleRule, on_delete=models.CASCADE, related_name="conditions")
    doc_type     = models.CharField(max_length=20, choices=StoredDocument.DOC_TYPE_CHOICES, blank=True, default="")
    doc          = models.ForeignKey(StoredDocument, on_delete=models.CASCADE, null=True, blank=True, help_text="Leave blank to match any doc of the given type")
    min_qty      = models.IntegerField(default=1)

    def __str__(self):
        target = self.doc.name if self.doc else f"any {self.doc_type}"
        return f"{target} × {self.min_qty}+"


class DrumReplacement(models.Model):
    machine_id = models.IntegerField(db_index=True)
    date       = models.DateField()
    time       = models.TimeField(null=True, blank=True)
    note       = models.CharField(max_length=255, blank=True, default="")
    datetime   = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-datetime", "-date"]
        verbose_name = "Drum Replacement"
        verbose_name_plural = "Drum Replacements"

    def save(self, *args, **kwargs):
        from datetime import datetime, time as dt_time
        t = self.time if self.time else dt_time(0, 0)
        self.datetime = datetime.combine(self.date, t)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Machine {self.machine_id} — drum replaced on {self.date}"


class MachineSupply(models.Model):
    """
    Tracks current stock of consumable supplies for a machine.
    One row per supply type per machine (unique together).
    """
    machine      = models.ForeignKey(
        Machine, on_delete=models.CASCADE, related_name="supplies"
    )
    supply_type  = models.CharField(
        max_length=20, choices=SUPPLY_TYPE_CHOICES,
        help_text="Type of supply"
    )
    quantity     = models.PositiveIntegerField(
        default=0,
        help_text="Units currently in stock"
    )
    pages_consumed = models.PositiveIntegerField(
        default=0,
        help_text="Pages printed off the unit currently in use, since the last "
                  "time it rolled over. Resets to 0 (and quantity drops by 1) "
                  "every time this accumulates a full yield_per_unit's worth "
                  "of pages. Not used for DRUM_ROLLER (no page yield)."
    )
    last_updated = models.DateTimeField(auto_now=True)
    note         = models.CharField(max_length=255, blank=True, default="")

    class Meta:
        unique_together = ("machine", "supply_type")
        ordering = ["supply_type"]

    def pages_available(self):
        """Pages this supply alone can still produce. None = no constraint (drum roller)."""
        yield_per_unit = SUPPLY_PAGES.get(self.supply_type)
        if yield_per_unit is None:
            return None
        total = self.quantity * yield_per_unit
        return max(0, total - self.pages_consumed)

    def consume_pages(self, pages):
        """
        Record `pages` printed pages against this supply's pool. Whole units
        get rolled off `quantity` as pages_consumed crosses each unit's
        yield_per_unit, with the remainder kept as progress on the unit
        currently in use. Call inside a transaction with the row locked
        (select_for_update) when multiple jobs could finish concurrently.

        DRUM_ROLLER (yield_per_unit=None) isn't page-gated, so this is a
        no-op for it — it's a spare part, not a consumable.
        """
        yield_per_unit = SUPPLY_PAGES.get(self.supply_type)
        if yield_per_unit is None or not pages:
            return
        self.pages_consumed += pages
        units_used = self.pages_consumed // yield_per_unit
        if units_used:
            self.quantity = max(0, self.quantity - units_used)
            self.pages_consumed = self.pages_consumed % yield_per_unit
        self.save(update_fields=["quantity", "pages_consumed", "last_updated"])

    def __str__(self):
        return (
            f"Machine {self.machine.machine_id} — "
            f"{self.get_supply_type_display()} × {self.quantity}"
        )
    
class RazorpayWebhookEvent(models.Model):
    """
    Logs every Razorpay webhook hit.
    event_id (x-razorpay-event-id header) is unique per event — used to
    prevent double-processing when Razorpay retries on non-2xx responses.
    """
    STATUS_CHOICES = [
        ("received",  "Received"),
        ("processed", "Processed"),
        ("ignored",   "Ignored"),
        ("failed",    "Failed"),
    ]

    event_id     = models.CharField(max_length=255, unique=True, db_index=True)
    event_type   = models.CharField(max_length=100)          # e.g. "payment.captured"
    payment_id   = models.CharField(max_length=100, blank=True, default="")
    amount_paise = models.PositiveIntegerField(default=0)    # Razorpay always sends paise
    machine_id   = models.IntegerField(null=True, blank=True)
    phone_no     = models.CharField(max_length=20, blank=True, default="")
    status       = models.CharField(max_length=20, choices=STATUS_CHOICES, default="received")
    raw_payload  = models.JSONField(default=dict)
    error        = models.TextField(blank=True, default="")
    received_at  = models.DateTimeField(auto_now_add=True)
    processed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-received_at"]
        verbose_name = "Razorpay Webhook Event"

    def __str__(self):
        return f"{self.event_type} | {self.payment_id} | {self.status}"
    
class AdminUser(models.Model):          # keep all your EXISTING fields
    ROLE_ADMIN      = "admin"
    ROLE_MERCHANT   = "merchant"
    ROLE_OPERATOR   = "operator"
    ROLE_MAINTAINER = "maintainer"
 
    ROLE_CHOICES = [
        (ROLE_ADMIN,      "Admin"),
        (ROLE_MERCHANT,   "Merchant"),
        (ROLE_OPERATOR,   "Operator"),
        (ROLE_MAINTAINER, "Maintainer"),
    ]
 
    # ── keep all your existing fields ────────────────────────────────────────
    email         = models.EmailField(unique=True)
    full_name     = models.CharField(max_length=255)
    phone_no      = models.CharField(max_length=20, blank=True)
    password_hash = models.CharField(max_length=255)
    google_sub    = models.CharField(max_length=255, blank=True, null=True, unique=True)
    is_active     = models.BooleanField(default=True)
    last_login    = models.DateTimeField(null=True, blank=True)
    created_at    = models.DateTimeField(auto_now_add=True)
 
    # ── NEW: role field ───────────────────────────────────────────────────────
    role = models.CharField(
        max_length=20,
        choices=ROLE_CHOICES,
        default=ROLE_ADMIN,            # existing users stay admin
    )
 
    # ── keep your existing methods ────────────────────────────────────────────
    def set_password(self, raw: str):
        import bcrypt
        self.password_hash = bcrypt.hashpw(raw.encode(), bcrypt.gensalt()).decode()
 
    def check_password(self, raw: str) -> bool:
        import bcrypt
        return bcrypt.checkpw(raw.encode(), self.password_hash.encode())
 
    @property
    def is_admin(self):      return self.role == self.ROLE_ADMIN
    @property
    def is_merchant(self):   return self.role == self.ROLE_MERCHANT
    @property
    def is_operator(self):   return self.role == self.ROLE_OPERATOR
    @property
    def is_maintainer(self): return self.role == self.ROLE_MAINTAINER
    @property
    def is_authenticated(self):
        return True

    @property
    def is_anonymous(self):
        return False
    class Meta:
        db_table = "admin_user"
 
    def __str__(self):
        return f"{self.full_name} <{self.email}> [{self.role}]"
    
class MachineAccess(models.Model):
    user    = models.ForeignKey(
        AdminUser, on_delete=models.CASCADE, related_name="machine_accesses"
    )
    machine = models.ForeignKey(
        "Machine", on_delete=models.CASCADE, related_name="user_accesses"
    )
    granted_at = models.DateTimeField(default=timezone.now)
    granted_by = models.ForeignKey(
        AdminUser, on_delete=models.SET_NULL,
        null=True, related_name="accesses_granted"
    )
 
    class Meta:
        db_table = "machine_access"
        unique_together = ("user", "machine")
 
    def __str__(self):
        return f"{self.user.email} → machine #{self.machine_id}"
 

class RolePermissions:
    """
    Pure-Python permission checker.  Instantiate with a role string.
    All attributes are boolean (read-only properties).
    """
 
    _MATRIX = {
        # key: (admin, merchant, operator, maintainer)
        "all_machines":             (True,  False, False, False),
        "view_revenue":             (True,  True,  False, False),
        "export_csv_pdf":           (True,  True,  False, False),  
        "delete_entries":           (True,  False, False, False),
        "award_katcoin":            (True,  False, False, False),
        "change_per_page_price":    (True,  True,  False, False),
        "manage_ads":               (True,  True,  False, False),
        "change_machine_status":    (True,  True,  True,  True ),
        "upload_user_document":     (True,  False, True,  False),
        "view_logistics":           (True,  True,  True,  True ),
        "edit_logistics":           (True,  True,  False, True ),  
        "edit_predefined_docs":     (True,  True,  True,  False),
        "change_doc_price":         (True,  True,  True,  False),
        "print_test_page":          (True,  True,  True,  True ),
        "register_machine":         (True,  False, False, False),
        "delete_machine":           (True,  False, False, False),
        "manage_bundles":           (True,  True,  False, False),
        "view_jobs":                (True,  True,  True,  True ),
        "view_job_amounts":         (True,  True,  False, False),
        "manage_users":             (True,  False, False, False),
    }
 
    _ROLE_INDEX = {
        AdminUser.ROLE_ADMIN:      0,
        AdminUser.ROLE_MERCHANT:   1,
        AdminUser.ROLE_OPERATOR:   2,
        AdminUser.ROLE_MAINTAINER: 3,
    }
 
    def __init__(self, role: str):
        self._role = role
        self._idx  = self._ROLE_INDEX.get(role, 3)   # default to most restrictive
 
    def __getattr__(self, name: str):
        if name.startswith("can_"):
            key = name[4:]                             
            row = self._MATRIX.get(key)
            if row is not None:
                return row[self._idx]
        raise AttributeError(name)
 
    def __repr__(self):
        return f"<RolePermissions role={self._role!r}>"
 
 

class RefreshToken(models.Model):
    """
    Persistent refresh token store — allows server-side revocation.
    """
    user       = models.ForeignKey(
        AdminUser, on_delete=models.CASCADE, related_name="refresh_tokens"
    )
    token_hash = models.CharField(max_length=255, unique=True, db_index=True)
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    revoked    = models.BooleanField(default=False)
    user_agent = models.CharField(max_length=512, blank=True, default="")
    ip_address = models.CharField(max_length=64, blank=True, default="")

    class Meta:
        ordering = ["-created_at"]

    def is_valid(self):
        return not self.revoked and timezone.now() < self.expires_at

    def __str__(self):
        return f"{self.user.email} — {'valid' if self.is_valid() else 'invalid'}"