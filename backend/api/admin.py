from django.contrib import admin

from .models import *

@admin.register(RazorpayWebhookEvent)
class WebhookEventAdmin(admin.ModelAdmin):
    list_display   = ["received_at", "event_type", "payment_id", "amount_paise", "machine_id", "phone_no", "status"]
    list_filter    = ["event_type", "status"]
    search_fields  = ["payment_id", "event_id", "phone_no"]
    readonly_fields = [
        "event_id", "event_type", "payment_id", "amount_paise",
        "machine_id", "phone_no", "raw_payload", "received_at",
        "processed_at", "error",
    ]
    ordering = ["-received_at"]



@admin.register(AdminUser)
class AdminUserAdmin(admin.ModelAdmin):
    list_display  = ["email", "full_name", "phone_no", "is_active", "last_login", "created_at"]
    list_filter   = ["is_active"]
    search_fields = ["email", "full_name", "phone_no"]
    readonly_fields = ["password_hash", "last_login", "created_at"]

    # Custom save: hash password if raw_password field is filled
    def save_model(self, request, obj, form, change):
        raw = form.data.get("raw_password", "").strip()
        if raw:
            obj.set_password(raw)
        super().save_model(request, obj, form, change)

    # Add raw_password input field to the form
    def get_form(self, request, obj=None, **kwargs):
        form = super().get_form(request, obj, **kwargs)
        form.base_fields["raw_password"] = \
            __import__("django.forms", fromlist=["CharField"]).CharField(
                required=not bool(obj),  # required only on create
                widget=__import__(
                    "django.forms", fromlist=["PasswordInput"]
                ).PasswordInput(render_value=False),
                label="Password (leave blank to keep existing)",
                help_text="Enter a strong password. Will be bcrypt-hashed.",
            )
        return form


class GarbaGroundImageInline(admin.TabularInline):
    model = GarbaGroundImage
    extra = 1


@admin.register(GarbaPass)
class GarbaPassAdmin(admin.ModelAdmin):
    list_display  = ["title", "is_active", "ground_name", "original_price", "discounted_price", "updated_at"]
    list_filter   = ["is_active"]
    readonly_fields = ["updated_at"]
    inlines       = [GarbaGroundImageInline]


@admin.register(RefreshToken)
class RefreshTokenAdmin(admin.ModelAdmin):
    list_display  = ["user", "expires_at", "revoked", "ip_address", "created_at"]
    list_filter   = ["revoked"]
    actions       = ["revoke_tokens"]

    def revoke_tokens(self, request, queryset):
        queryset.update(revoked=True)
    revoke_tokens.short_description = "Revoke selected tokens"