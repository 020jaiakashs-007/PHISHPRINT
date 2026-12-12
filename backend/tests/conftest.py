import os
import secrets

os.environ.setdefault("PHISHPRINT_CSRF_SECRET", secrets.token_urlsafe(48))
