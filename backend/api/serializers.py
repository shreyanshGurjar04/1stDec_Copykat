from rest_framework import serializers
from django.conf import settings
from django.db.models import Q
from .models import *

# BASE_URL is now read from settings (which reads from .env)
# Local dev:   http://127.0.0.1:8000
# Production:  https://api.copykat.co.in
BASE_URL = getattr(settings, "BASE_URL", "http://127.0.0.1:8000")


class ServerSerializer(serializers.ModelSerializer):
    class Meta:
        model = Machine
        fields = '__all__'


class PrintSerializer(serializers.ModelSerializer):
    class Meta:
        model = PrintJob
        fields = '__all__'
        ordering = ['-created_at']


class RecentJobSerializer(serializers.ModelSerializer):
    """Slim job shape for the kiosk's "recent jobs" list - no `pdf` blob."""
    class Meta:
        model = PrintJob
        exclude = ['pdf']


class CombineSerializer(serializers.ModelSerializer):
    """
    Context flags (all optional, default = old behaviour):
      lite=True      -> config only: no print_jobs / total_jobs / pending_jobs
      jobs_limit=N   -> print_jobs limited to the N newest, without `pdf`
      slim=True      -> full job history but WITHOUT the heavy `pdf` column
                        (the column is never even read from the DB)
      since_id=N     -> only jobs with id > N ...
      track_ids=[..] -> ... plus these specific jobs (so status changes on
                        jobs the client already has come through)
      jobs_only=True -> response contains ONLY `print_jobs` (for polling)
    """
    print_jobs   = serializers.SerializerMethodField()
    icon_url     = serializers.SerializerMethodField()
    total_jobs   = serializers.SerializerMethodField()
    pending_jobs = serializers.SerializerMethodField()

    class Meta:
        model = Machine
        fields = [
            'machine_id', 'name', 'machine_type', 'machine_status',
            'location', 'installed_on', 'pages_left', 'token',
            # B&W / Colour paper stock split
            'bw_pages_left', 'colour_pages_left', 'bw_max_capacity', 'colour_max_capacity',
            # "One printer only" mode (A4 = A3 normal x 2)
            'single_printer_mode',
            'owner_name', 'owner_phone', 'owner_email', 'per_page_price',
            'cartridge_limit', 'drum_limit', 'max_capacity',
            # duplex
            'double_side_enabled', 'double_side_price',
            # paper size — a3_pages_left/a3_max_capacity mirror
            # pages_left/max_capacity above but for the A3 tray
            'a3_enabled', 'a3_price', 'a3_double_side_price', 'a3_pages_left', 'a3_max_capacity',
            'a3_cartridge_pages_left', 'a3_cartridge_max_capacity',
            # colour
            'colour_enabled', 'colour_price', 'a3_colour_price',
            # colour + double-side (per sheet)
            'colour_double_side_price', 'a3_colour_double_side_price',
            # plain (blank) paper sales — buttons on the kiosk + per-sheet prices
            'plain_paper_enabled', 'plain_a4_price', 'plain_a3_price', 'plain_a3_cartridge_price',
            'plain_a4_enabled', 'plain_a3_enabled', 'plain_a3_cartridge_enabled',
            # which paper sits in which printer tray (Main / Bypass)
            'main_tray_paper', 'bypass_tray_paper',
            # print layout
            'pages_per_sheet_enabled', 'orientation_enabled',
            # final pre-payment preview
            'final_preview_enabled',
            # print density slider (per-machine opt-in)
            'print_density_enabled',
            # Book (saddle-stitch) option on the kiosk — per-machine opt-in
            'book_enabled',
            # "coming soon" teaser banner (pages-per-sheet upsell)
            'coming_soon_banner_enabled',
            # revenue share
            'revenue_share_percent',
            # admin-only free printing
            'free_print_enabled',
            # public "Start Printing" picker visibility
            'show_on_start_screen',
            # print-job chunking
            'pdf_chunk_size',
            # Garba popup opt-in — per-machine, backend-tracked (Machine.garba_popup_enabled)
            'garba_popup_enabled',
            'icon_url', 'print_jobs', 'total_jobs', 'pending_jobs',

            'is_online', 'offline_print_enabled', 'offline_forced', 
            'offline_provisioned', 'offline_wifi_ssid'
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.context.get("jobs_only"):
            for name in list(self.fields):
                if name != "print_jobs":
                    self.fields.pop(name, None)
        elif self.context.get("lite"):
            for f in ("print_jobs", "total_jobs", "pending_jobs"):
                self.fields.pop(f, None)

    def get_icon_url(self, obj):
        if obj.icon:
            return f"{BASE_URL}/media/{obj.icon.name}"
        return None

    def get_print_jobs(self, obj):
        ctx = self.context
        since_id = ctx.get("since_id")
        if since_id is not None:
            q = Q(id__gt=since_id)
            track = ctx.get("track_ids")
            if track:
                q |= Q(id__in=track)
            jobs = obj.print_jobs.defer("pdf").filter(q).order_by('-id')
            return RecentJobSerializer(jobs, many=True).data

        limit = ctx.get("jobs_limit")
        if limit:
            jobs = obj.print_jobs.defer("pdf").order_by('-id')[:limit]
            return RecentJobSerializer(jobs, many=True).data

        if ctx.get("slim"):
            jobs = obj.print_jobs.defer("pdf").order_by('-id')
            return RecentJobSerializer(jobs, many=True).data

        jobs = obj.print_jobs.all().order_by('-id')
        return PrintSerializer(jobs, many=True).data

    def get_total_jobs(self, obj):
        return obj.print_jobs.count()

    def get_pending_jobs(self, obj):
        return obj.print_jobs.filter(
            status__in=["PENDING", "PRINTING", "DELAY"]
        ).count()


class PublicMachineSerializer(serializers.ModelSerializer):
    """
    Minimal, public-safe representation used by the "Start Printing" machine
    picker on the marketing site. Only machines with show_on_start_screen=True
    are ever serialized with this — no owner/financial/token fields exposed.
    """
    icon_url = serializers.SerializerMethodField()

    class Meta:
        model = Machine
        fields = [
            'machine_id', 'name', 'location',
            'machine_status', 'icon_url',
        ]

    def get_icon_url(self, obj):
        if obj.icon:
            return f"{BASE_URL}/media/{obj.icon.name}"
        return None


class AdDataDetchSerilizer(serializers.ModelSerializer):
    class Meta:
        model = Advertisement
        fields = '__all__'


class WalletSerializer(serializers.ModelSerializer):
    class Meta:
        model = KatCoinWallet
        fields = '__all__'


class CartridgeRefillSerializer(serializers.ModelSerializer):
    class Meta:
        model = KatCoinWallet
        fields = '__all__'


class StoredDoc(serializers.ModelSerializer):
    class Meta:
        model = StoredDocument
        fields = '__all__'


class DrumRefillSerializer(serializers.ModelSerializer):
    class Meta:
        model = DrumReplacement
        fields = '__all__'


class SupplySerializer(serializers.ModelSerializer):
    supply_type_display = serializers.CharField(
        source="get_supply_type_display", read_only=True
    )
    pages_available = serializers.SerializerMethodField()

    class Meta:
        model  = MachineSupply
        fields = [
            "id", "machine", "supply_type", "supply_type_display",
            "quantity", "pages_consumed", "pages_available", "note", "last_updated",
        ]
        read_only_fields = ["id", "last_updated"]

    def get_pages_available(self, obj):
        return obj.pages_available()


class RevenueSharePayoutSerializer(serializers.ModelSerializer):
    """
    Read-shape for a machine's monthly revenue-share row — used by the
    admin's "Revenue Share" tab (REVENUE-type machines only).
    """
    status_display = serializers.CharField(source="get_status_display", read_only=True)
    screenshot_url = serializers.SerializerMethodField()
    marked_by_name = serializers.SerializerMethodField()

    class Meta:
        model = RevenueSharePayout
        fields = [
            "id", "machine", "period_year", "period_month",
            "total_pages_printed", "total_revenue",
            "revenue_share_percent", "share_amount",
            "status", "status_display", "screenshot_url",
            "paid_at", "marked_by_name", "note",
            "created_at", "updated_at",
        ]

    def get_screenshot_url(self, obj):
        if obj.payment_screenshot:
            return f"{BASE_URL}/media/{obj.payment_screenshot.name}"
        return None

    def get_marked_by_name(self, obj):
        return obj.marked_by.full_name if obj.marked_by else None


class GarbaGroundImageSerializer(serializers.ModelSerializer):
    image_url = serializers.SerializerMethodField()

    class Meta:
        model = GarbaGroundImage
        fields = ['id', 'image_url', 'order']

    def get_image_url(self, obj):
        if obj.image:
            return f"{BASE_URL}/media/{obj.image.name}"
        return None


class GarbaPassSerializer(serializers.ModelSerializer):
    pass_image_url = serializers.SerializerMethodField()
    ground_images  = serializers.SerializerMethodField()

    class Meta:
        model = GarbaPass
        fields = [
            'id', 'is_active', 'order', 'title', 'pass_image_url', 'ground_name',
            'description', 'location_url', 'original_price', 'discounted_price',
            'google_form_url', 'ground_images', 'created_at', 'updated_at',
        ]

    def get_pass_image_url(self, obj):
        if obj.pass_image:
            return f"{BASE_URL}/media/{obj.pass_image.name}"
        return None

    def get_ground_images(self, obj):
        imgs = obj.ground_images.all().order_by('order', 'id')
        return GarbaGroundImageSerializer(imgs, many=True).data


class GarbaBannerSerializer(serializers.ModelSerializer):
    image_url = serializers.SerializerMethodField()

    class Meta:
        model = GarbaBanner
        fields = ['id', 'image_url', 'link_url', 'order', 'is_active', 'uploaded_at']

    def get_image_url(self, obj):
        if obj.image:
            return f"{BASE_URL}/media/{obj.image.name}"
        return None


class EventRegistrationSerializer(serializers.ModelSerializer):
    """Admin read-shape for an event ticket purchase, incl. file URLs."""
    aadhar_url             = serializers.SerializerMethodField()
    aadhar_is_pdf          = serializers.SerializerMethodField()
    payment_screenshot_url = serializers.SerializerMethodField()
    status_display         = serializers.CharField(source="get_status_display", read_only=True)
    tickets                = serializers.IntegerField(read_only=True)

    class Meta:
        model = EventRegistration
        fields = [
            'id', 'event', 'full_name', 'phone_no', 'institute', 'vehicle_type',
            'guest_count', 'guest_names', 'tickets',
            'discount_mode', 'ticket_price', 'copykat_discount', 'amount_payable',
            'payment_method', 'aadhar_url', 'aadhar_is_pdf', 'payment_screenshot_url',
            'status', 'status_display', 'admin_note', 'verified_at', 'created_at',
        ]

    def get_aadhar_url(self, obj):
        return f"{BASE_URL}/media/{obj.aadhar.name}" if obj.aadhar else None

    def get_aadhar_is_pdf(self, obj):
        return bool(obj.aadhar and obj.aadhar.name.lower().endswith(".pdf"))

    def get_payment_screenshot_url(self, obj):
        return f"{BASE_URL}/media/{obj.payment_screenshot.name}" if obj.payment_screenshot else None