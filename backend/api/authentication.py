import jwt
from django.conf import settings
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from .models import AdminUser
 
 
class JWTAuthentication(BaseAuthentication):
    """
    Reads: Authorization: Bearer <jwt>
    Validates the token, looks up the user, returns (user, token).
    Returns None (anonymous) if no Authorization header is present,
    so public endpoints still work with AllowAny permission.
    """
 
    def authenticate(self, request):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return None  # no token → fall through to permission check
 
        raw_token = auth_header.split(" ", 1)[1].strip()
        if not raw_token:
            return None
 
        try:
            payload = jwt.decode(
                raw_token,
                settings.JWT_SECRET,
                algorithms=["HS256"],
            )
        except jwt.ExpiredSignatureError:
            raise AuthenticationFailed("Token has expired — please log in again.")
        except jwt.InvalidTokenError as exc:
            raise AuthenticationFailed(f"Invalid token: {exc}")
 
        user_id = payload.get("user_id")
        if not user_id:
            raise AuthenticationFailed("Token payload is missing 'user_id'.")
 
        try:
            user = AdminUser.objects.get(id=user_id)
        except AdminUser.DoesNotExist:
            raise AuthenticationFailed("User account not found.")
 
        if not user.is_active:
            raise AuthenticationFailed("This account has been deactivated.")
 
        return (user, raw_token)
 
    def authenticate_header(self, request):
        """Returned in WWW-Authenticate header on 401 responses."""
        return 'Bearer realm="api"'
 
 
# ── Optional: role-based permission classes ───────────────────────────────────
 
from rest_framework.permissions import BasePermission
 
 
class IsAdminRole(BasePermission):
    """Allows access only to users with role='admin'."""
    message = "Admin role required."
 
    def has_permission(self, request, view):
        return (
            request.user
            and request.user.is_authenticated
            and getattr(request.user, "role", None) == "admin"
        )
 
 
class IsMachineToken(BasePermission):
    """
    For kiosk/Pi endpoints: checks that the machine token in the request body
    matches the stored token.  Used as an alternative to JWT for hardware clients.
 
    Expects request.data to contain 'machine_id' and 'token'.
    """
    message = "Invalid or missing machine token."
 
    def has_permission(self, request, view):
        from .models import Machine
        machine_id = request.data.get("machine_id") or request.query_params.get("machine_id")
        token      = request.data.get("token")      or request.query_params.get("token")
 
        if not machine_id or not token:
            return False
 
        machine = Machine.objects.filter(machine_id=machine_id).first()
        return machine is not None and machine.token == token