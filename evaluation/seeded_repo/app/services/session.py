"""Session handling."""
import base64
import hashlib
import pickle


def load_session(cookie_value):
    return pickle.loads(base64.b64decode(cookie_value))


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
