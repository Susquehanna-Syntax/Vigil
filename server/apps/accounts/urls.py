from django.urls import path

from . import local as local_views
from . import views

urlpatterns = [
    path("local/", local_views.local_accounts, name="accounts-local"),
    path("local/<uuid:host_id>/<str:username>/disable/", local_views.local_account_disable,
         name="accounts-local-disable"),
    path("local/<uuid:host_id>/<str:username>/enable/", local_views.local_account_enable,
         name="accounts-local-enable"),
    path("local/<uuid:host_id>/<str:username>/delete/", local_views.local_account_delete,
         name="accounts-local-delete"),
    path("capabilities/", views.capabilities_index, name="capabilities-index"),
    path("settings-access/", views.settings_access_index, name="settings-access"),
    path("users/", views.users_index, name="users-index"),
    path("users/<int:user_id>/", views.user_detail, name="user-detail"),
    path("users/<int:user_id>/role/", views.user_role, name="user-role"),
    path("totp/", views.totp_status, name="totp-status"),
    path("totp/enroll/", views.totp_enroll_start, name="totp-enroll-start"),
    path("totp/enroll/confirm/", views.totp_enroll_confirm, name="totp-enroll-confirm"),
    path("totp/disable/", views.totp_disable, name="totp-disable"),
    path("totp/debug-code/", views.totp_debug_code, name="totp-debug-code"),
    path("security-keys/", views.security_keys_list, name="security-keys-list"),
    path("security-keys/register/options/", views.security_key_register_options,
         name="security-key-register-options"),
    path("security-keys/register/", views.security_key_register, name="security-key-register"),
    path("security-keys/assert/options/", views.security_key_assert_options,
         name="security-key-assert-options"),
    path("security-keys/assert/", views.security_key_assert, name="security-key-assert"),
    # Same path, split by method: PATCH renames, DELETE removes.
    path("security-keys/<int:key_id>/", views.security_key_detail, name="security-key-detail"),
    path("session/activity/", views.session_activity, name="session-activity"),
    path("session/", views.session_status, name="session-status"),
    path("me/avatar/", views.my_avatar, name="my-avatar"),
    # Personal read-only tokens (issue #109). Session-only: these names are in
    # the 109.1 denylist, so a token cannot mint, rotate or retire one.
    path("tokens/", views.personal_token_index, name="personal-token-list"),
    path("tokens/<uuid:token_id>/", views.personal_token_detail,
         name="personal-token-detail"),
    path("tokens/<uuid:token_id>/regenerate/", views.personal_token_regenerate,
         name="personal-token-regenerate"),
]
