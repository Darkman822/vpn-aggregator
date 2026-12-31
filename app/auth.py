"""Password hashing (pbkdf2) + signed session cookie. Stdlib only."""
import hashlib, hmac, os, secrets, time

def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
    return f"pbkdf2${salt.hex()}${dk.hex()}"

def verify_password(pw, stored):
    try:
        _, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000)
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False

class Sessions:
    def __init__(self, secret=None, ttl=7 * 24 * 3600):
        self.secret = (secret or os.environ.get("SESSION_SECRET")
                       or secrets.token_hex(32)).encode()
        self.ttl = ttl
    def issue(self, username):
        exp = str(int(time.time()) + self.ttl)
        msg = f"{username}.{exp}"
        sig = hmac.new(self.secret, msg.encode(), hashlib.sha256).hexdigest()
        return f"{msg}.{sig}"
    def check(self, token):
        if not token: return None
        try:
            username, exp, sig = token.rsplit(".", 2)
            msg = f"{username}.{exp}"
            good = hmac.new(self.secret, msg.encode(), hashlib.sha256).hexdigest()
            if hmac.compare_digest(sig, good) and int(exp) > time.time():
                return username
        except Exception:
            pass
        return None
