import os, json, time, base64, hashlib, hmac, math
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

DEVELOPMENT_JWT_SECRET = 'development-only-secret-change-me'
JWT_SECRET = os.getenv('JWT_SECRET', DEVELOPMENT_JWT_SECRET)

# Placeholder values that appear in this repository's examples and must never be used in a deployment.
KNOWN_PLACEHOLDER_SECRETS = {DEVELOPMENT_JWT_SECRET, 'replace-with-a-long-random-secret-before-use',
                             'local-demo-secret-change-this-before-use', '<long-random-secret>'}
PLACEHOLDER_WORDS = ('change', 'replace', 'secret', 'password', 'example', 'default', 'placeholder')
MIN_SECRET_LENGTH = 32
MIN_DISTINCT_CHARACTERS = 12
MIN_ESTIMATED_BITS = 128
SECRET_HELP = ('Generate one with a cryptographically secure generator, for example:\n'
               '  python -c "import secrets; print(secrets.token_urlsafe(48))"\n'
               'and store it only in the hosting platform\'s secret variables.')


def jwt_secret_problems(secret: str | None, name: str = 'JWT_SECRET') -> list[str]:
    """Reasons a signing secret (JWT_SECRET, FRONTEND_PROXY_KEY) is unsuitable for production (empty list = acceptable).

    These checks reject missing, placeholder, short, repetitive and low-variety values. Passing them does not prove a
    value is random: a secret must still come from a cryptographically secure generator such as Python's ``secrets``.
    """
    if secret is None or not secret.strip():
        return [f'{name} is missing or empty']
    problems = []
    lowered = secret.lower()
    if secret in KNOWN_PLACEHOLDER_SECRETS:
        problems.append(f'{name} is a default or example value from this repository')
    elif any(word in lowered for word in PLACEHOLDER_WORDS):
        problems.append(f'{name} contains a placeholder word (' + ', '.join(w for w in PLACEHOLDER_WORDS if w in lowered) + ')')
    if len(secret) < MIN_SECRET_LENGTH:
        problems.append(f'{name} is {len(secret)} characters; at least {MIN_SECRET_LENGTH} are required')
    distinct = len(set(secret))
    if distinct < MIN_DISTINCT_CHARACTERS:
        problems.append(f'{name} uses only {distinct} distinct characters; at least {MIN_DISTINCT_CHARACTERS} are required')
    # Shannon estimate from the character frequencies: an upper bound on the real entropy, used only to reject weak values.
    counts = [secret.count(c) for c in set(secret)]
    bits = -sum(n * math.log2(n / len(secret)) for n in counts)
    if bits < MIN_ESTIMATED_BITS:
        problems.append(f'{name} has too little character variety (about {bits:.0f} bits estimated; at least {MIN_ESTIMATED_BITS} required)')
    if any(secret == secret[:p] * (len(secret) // p) + secret[:len(secret) % p] for p in range(1, len(secret) // 2 + 1)):
        problems.append(f'{name} is a repeated pattern')
    run, longest, step = 1, 1, 0
    for a, b in zip(secret, secret[1:]):
        diff = ord(b) - ord(a)  # count runs that keep stepping the same way: abcdef, 654321
        run = run + 1 if diff in (1, -1) and (run == 1 or diff == step) else (2 if diff in (1, -1) else 1)
        step = diff
        longest = max(longest, run)
    if longest >= 6:
        problems.append(f'{name} contains a run of 6 or more sequential characters (such as abcdef or 123456)')
    return problems


def require_production_jwt_secret(secret: str | None) -> None:
    """Refuse to start a production deployment with an unsuitable JWT secret."""
    problems = jwt_secret_problems(secret)
    if problems:
        raise RuntimeError('DEPLOYMENT_MODE=production refuses to start: ' + '; '.join(problems) + '.\n' + SECRET_HELP)

def hash_password(password: str) -> str:
    salt=os.urandom(16); digest=hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 310000)
    return 'pbkdf2_sha256$310000$'+base64.urlsafe_b64encode(salt).decode()+'$'+base64.urlsafe_b64encode(digest).decode()
def verify_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt, expected=stored.split('$'); got=hashlib.pbkdf2_hmac('sha256', password.encode(), base64.urlsafe_b64decode(salt), int(rounds))
        return hmac.compare_digest(base64.urlsafe_b64encode(got).decode(), expected)
    except Exception: return False

def b64(x: bytes) -> str: return base64.urlsafe_b64encode(x).rstrip(b'=').decode()
def create_token(username: str, role: str, minutes: int=60) -> str:
    head=b64(json.dumps({'alg':'HS256','typ':'JWT'}, separators=(',',':')).encode()); payload=b64(json.dumps({'sub':username,'role':role,'exp':int(time.time())+minutes*60},separators=(',',':')).encode())
    msg=f'{head}.{payload}'; sig=b64(hmac.new(JWT_SECRET.encode(),msg.encode(),hashlib.sha256).digest()); return f'{msg}.{sig}'
def decode_token(token: str):
    try:
        h,p,s=token.split('.'); msg=f'{h}.{p}'; expected=b64(hmac.new(JWT_SECRET.encode(),msg.encode(),hashlib.sha256).digest())
        if not hmac.compare_digest(s,expected): return None
        data=json.loads(base64.urlsafe_b64decode(p+'='*((4-len(p)%4)%4)))
        if int(data['exp']) < int(time.time()): return None
        return data
    except Exception: return None

def new_device_keypair():
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    priv=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
    pub=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    fingerprint=hashlib.sha256(pub.encode()).hexdigest()
    return priv,pub,fingerprint

def sign_payload(private_pem: str, payload: str) -> str:
    key=serialization.load_pem_private_key(private_pem.encode(),password=None)
    return base64.b64encode(key.sign(payload.encode(),padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=padding.PSS.MAX_LENGTH),hashes.SHA256())).decode()
def verify_signature(public_pem: str, payload: str, signature: str) -> bool:
    try:
        key=serialization.load_pem_public_key(public_pem.encode())
        key.verify(base64.b64decode(signature),payload.encode(),padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=padding.PSS.MAX_LENGTH),hashes.SHA256()); return True
    except Exception: return False


def require_production_frontend_key(key: str | None, jwt_secret: str | None) -> None:
    """FRONTEND_PROXY_KEY is optional; when set it must be strong and different from JWT_SECRET."""
    if key is None:
        return
    problems = jwt_secret_problems(key, 'FRONTEND_PROXY_KEY')
    if jwt_secret and key == jwt_secret:
        problems.append('FRONTEND_PROXY_KEY must be different from JWT_SECRET')
    if problems:
        raise RuntimeError('DEPLOYMENT_MODE=production refuses to start: ' + '; '.join(problems) + '.\n' + SECRET_HELP)
