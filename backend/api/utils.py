import secrets

def generate_token():
    return secrets.token_hex(32)  # Generates a secure 64-char token
