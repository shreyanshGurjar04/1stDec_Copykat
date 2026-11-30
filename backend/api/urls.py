from django.urls import path

from .import views
from .views import *

urlpatterns = [
    path('get-machine-token/<int:machine_id>/', views.get_machine_token,          name='get_machine_token'),
    path('pageupdate/',                         PageUpdateView.as_view(),          name='page-update'),
    path('update-report/',                      UpdateReportView.as_view(),        name='update-report'),

    # ── Page Management ────────────────────────────────────────────────────────
    path('set-pages/',                          SetPagesView.as_view(),            name='set-pages'),
    path('get-pages-init/<int:machine_id>/',    GetPagesInitView.as_view(),        name='get-pages-init'),
    path('ack-page-reset/',                     AcknowledgeResetView.as_view(),    name='ack-page-reset'),
    path('get-pricing/<int:machine_id>/',       GetPricingView.as_view(),          name='get-pricing'),

    # ── Document conversion ───────────────────────────────────────────────────
    # DOCX/DOC → PDF, preserving the margins/page setup from the original file.
    # Called by the frontend right after a .docx is selected, before it's
    # folded into the normal PDF print pipeline.
    path('convert-doc/',                         ConvertDocumentView.as_view(),     name='convert-doc'),

    # ── Print job lifecycle ───────────────────────────────────────────────────
    path('uploadServer/',                       UploadPrintJob.as_view(),          name='upload-print-job'),
    path('get-print/<int:machine_id>/',         Printout.as_view(),                name='get-print'),
    path('api2/get-print/<int:machine_id>/',    PrintoutLongPoll.as_view(),        name='get-print-longpoll'),
    path('delete-pdf/<int:machine_id>/',        DeleteMachinePDF.as_view(),        name='delete-pdf'),

    # ── DELAY-CAT OTP verification ────────────────────────────────────────────
    path('verify-otp/',                         VerifyOTPView.as_view(),           name='verify-otp'),

    # ── Read-only data ────────────────────────────────────────────────────────
    path('chkServer/',                          CheckData.as_view(),               name='server-data'),
    path('chkServer/<int:machine_id>/',         CheckDataByMachine.as_view(),      name='server-data-by-machine'),

    # ── Machine CRUD (admin) ───────────────────────────────────────────────────
    # POST /api/machines/register/         → register a new machine
    # GET  /api/machines/                  → list all machines (lightweight, no jobs)
    # GET  /api/machines/<machine_id>/     → single machine meta (no jobs)
    # PUT  /api/machines/<machine_id>/update/ → update name/type/location
    # DELETE /api/machines/<machine_id>/delete/ → delete machine
    path('machines/register/',                  MachineRegisterView.as_view(),     name='machine-register'),
    path('machines/public/',                    PublicMachineListView.as_view(),   name='machine-list-public'),
    path('machines/',                           MachineListView.as_view(),         name='machine-list'),
    path('machines/<int:machine_id>/',          MachineSingleView.as_view(),       name='machine-single'),
    path('machines/<int:machine_id>/update/',   MachineUpdateView.as_view(),       name='machine-update'),
    path('machines/<int:machine_id>/delete/',   MachineDeleteView.as_view(),       name='machine-delete'),

    # ── Payments ──────────────────────────────────────────────────────────────
    path('razorpay-key/',                       razorpay_key,                      name='razorpay-key'),

    # ── Advertisements ────────────────────────────────────────────────────────
    path('upload-ad/',                          AdUploadGlobal.as_view(),          name='upload-ad'),
    path('get-ad/',                             AdUploadGlobal.as_view(),          name='get-ad'),

    # ── Debug ─────────────────────────────────────────────────────────────────
    path('check-db/',                           check_db,                          name='check-db'),

    path("update-status/",                      views.UpdateJobStatusView.as_view()),
    path('delete-job/',                         views.delete_print_job,            name='delete_print_job'),

     # ── KatCoin ───────────────────────────────────────────────────────────────
     path('katcoin/award/',          KatCoinAwardView.as_view(),    name='katcoin-award'),
     path('katcoin/deduct/',         KatCoinDeductView.as_view(),   name='katcoin-deduct'),
     path('katcoin/redeem/',         KatCoinRedeemView.as_view(),   name='katcoin-redeem'),
     path('katcoin/people/',         KatCoinPeopleView.as_view(),   name='katcoin-people'),  # ← move here
     path('katcoin/recent/',         KatCoinRecentView.as_view(),   name='katcoin-recent'),  # ← must stay above the <phone_no> catch-all
     path('katcoin/history/<str:phone_no>/', KatCoinHistoryView.as_view(), name='katcoin-history'),  # ← before catch-all
     path('katcoin/<str:phone_no>/', KatCoinBalanceView.as_view(),  name='katcoin-balance'), # ← catch-all stays last

    # ── Cartridge Refill ──────────────────────────────────────────────────────
    path('refills/<int:machine_id>/',           CartridgeRefillView.as_view(),     name='refills-list'),
    path('refills/<int:machine_id>/<int:refill_id>/', CartridgeRefillView.as_view(), name='refills-detail'),

    # ── Stored documents ──────────────────────────────────────────────────────
    path('stored-docs/',                        StoredDocumentView.as_view(),      name='stored-docs-list'),
    path('stored-docs/<int:doc_id>/',           StoredDocumentView.as_view(),      name='stored-docs-detail'),
    path('print-stored-doc/',                   PrintStoredDocView.as_view(),      name='print-stored-doc'),
    path('proxy-doc/<int:doc_id>/',             views.proxy_stored_doc,            name='proxy-stored-doc'),

    # ── Drum tracker ──────────────────────────────────────────────────────────
    path("drums/<int:machine_id>/",             drum_list_create,                  name="drum-list-create"),
    path("drums/<int:machine_id>/<int:drum_id>/", drum_detail,                    name="drum-detail"),

    # ── Bundle rules ──────────────────────────────────────────────────────────────
    path('bundles/',            BundleRuleView.as_view(), name='bundle-list'),
    path('bundles/<int:bundle_id>/', BundleRuleView.as_view(), name='bundle-detail'),

    # ── Supply management ─────────────────────────────────────────────────────────
    path('supplies/<int:machine_id>/',                    SupplyView.as_view(),          name='supply-list'),
    path('supplies/<int:machine_id>/<str:supply_type>/',  SupplyView.as_view(),          name='supply-detail'),
    path('supplies/<int:machine_id>/estimate/',            SupplyEstimateView.as_view(),  name='supply-estimate'),

    # ── Revenue Sharing (monthly merchant payouts + invoices) ─────────────────
    path('revenue-sharing/<int:machine_id>/',
         RevenueSharingView.as_view(),                     name='revenue-sharing-list'),
    path('revenue-sharing/<int:machine_id>/<int:year>/<int:month>/mark-paid/',
         RevenueSharingMarkPaidView.as_view(),              name='revenue-sharing-mark-paid'),
    path('revenue-sharing/<int:machine_id>/<int:year>/<int:month>/invoice/',
         RevenueSharingInvoiceView.as_view(),               name='revenue-sharing-invoice'),

    path('razorpay-webhook/', razorpay_webhook, name='razorpay-webhook'),

    # ── Garba Passes (Navratri promo) ─────────────────────────────────────────
    path('garba/passes/',                          GarbaPassView.as_view(),        name='garba-pass-list'),
    path('garba/passes/<int:pass_id>/',             GarbaPassView.as_view(),        name='garba-pass-detail'),
    path('garba/passes/<int:pass_id>/images/',      GarbaGroundImageView.as_view(), name='garba-image-add'),
    path('garba/images/<int:image_id>/',            GarbaGroundImageView.as_view(), name='garba-image-detail'),
    path('garba/banners/',                          GarbaBannerView.as_view(),      name='garba-banner-list'),
    path('garba/banners/<int:banner_id>/',          GarbaBannerView.as_view(),      name='garba-banner-detail'),
    # Legacy singleton-shaped endpoint — kept so any already-deployed kiosk
    # popup still gets a single object back. New code uses garba/passes/.
    path('garba/',                                  GarbaPassLegacyView.as_view(),  name='garba-pass-legacy'),

    # ── Event ticket registrations (Ratri After Navratri) ─────────────────────
    path('event-register/',                         EventRegisterView.as_view(),           name='event-register'),
    path('event-register/<int:reg_id>/',            EventRegistrationDetailView.as_view(), name='event-register-detail'),

    path("auth/login/",         login,               name="auth-login"),
    path("auth/login/google/",  login_google,         name="auth-login-google"),
    path("auth/logout/",        logout,              name="auth-logout"),
    path("auth/refresh/",       refresh_token_view,  name="auth-refresh"),
    path("auth/me/",            me,                  name="auth-me"),
    path("auth/register-admin/", register_admin,     name="auth-register-admin"),
 
    # User management
    path("users/",              user_list,   name="user-list"),
    path("users/<int:user_id>/", user_detail, name="user-detail"),
    path("users/<int:user_id>/delete/", delete_user_account, name="user-delete"),  # ← add this

 
    # Machine ↔ User access
    path("machines/<int:machine_id>/users/",machine_users, name="machine-users"),
    path("machines/<int:machine_id>/users/<int:user_id>/",machine_user_revoke, name="machine-user-revoke"),

    # Test page
    path('print-test-page/', PrintTestPageView.as_view(), name='print-test-page'),

    # ── Full data backup (admin only, downloads one JSON file) ────────────────
    path('backup/export/', backup_export, name='backup-export'),

    path('stream-print-signal/<int:machine_id>/', views.PrintJobStreamView.as_view(), name='stream-print-signal'),

    # ── Job cancel (admin dashboard → Pi cancel signal) ───────────────────────
    # Step 1: Admin hits this  → sets status=CANCELLED, deletes PDF files
    path('jobs/<int:job_id>/cancel/',        CancelPrintJobView.as_view(),   name='job-cancel'),
    # Step 2: Pi polls this every ~2s during printing → gets {"cancel": true/false}
    path('jobs/<int:job_id>/cancel-check/',  JobCancelCheckView.as_view(),   name='job-cancel-check'),
        # Manually mark a job as DONE (admin dashboard) — no file deletion, no Pi signal
    path('jobs/<int:job_id>/mark-done/',     MarkJobDoneView.as_view(),      name='job-mark-done'),
    # Pi confirms download -> server deletes the files immediately
    path('jobs/<int:job_id>/files-received/', JobFilesReceivedView.as_view(), name='job-files-received'),



    # ── Offline Printing API ──────────────────────────────────────────────────
    path('offline/heartbeat/', views.OfflineHeartbeatView.as_view(), name='offline-heartbeat'),
    path('offline/provision/', views.OfflineProvisionView.as_view(), name='offline-provision'),
    path('offline/ticket/',    views.OfflineTicketView.as_view(),    name='offline-ticket'),
    path('offline/receipt/',   views.OfflineReceiptSyncView.as_view(), name='offline-receipt'),
]