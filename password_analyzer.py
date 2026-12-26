import hashlib
import secrets
import sqlite3
import string

COMMON = {"password", "123456", "12345678", "qwerty",
          "admin", "welcome", "iloveyou", "password123"}

db = sqlite3.connect("passwords.db")
db.execute("CREATE TABLE IF NOT EXISTS history (salt BLOB, hash BLOB)")


def make_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)


def is_reused(password):
    rows = db.execute("SELECT salt, hash FROM history")
    return any(make_hash(password, s) == h for s, h in rows)


def save_password(password):
    salt = secrets.token_bytes(16)
    db.execute("INSERT INTO history VALUES (?, ?)",
               (salt, make_hash(password, salt)))
    db.commit()


def analyze(password):
    checks = [
        (len(password) >= 12, "Use at least 12 characters"),
        (any(c.islower() for c in password), "Add a lowercase letter"),
        (any(c.isupper() for c in password), "Add an uppercase letter"),
        (any(c.isdigit() for c in password), "Add a number"),
        (any(c in string.punctuation for c in password), "Add a symbol"),
        (len(set(password)) >= 8, "Use more unique characters"),
    ]
    score = sum(ok for ok, _ in checks)
    tips = [tip for ok, tip in checks if not ok]
    if password.lower() in COMMON:
        score = 0
        tips.append("This is a very common password")
    return score, tips


def suggest(length=14):
    chars = string.ascii_letters + string.digits + "!@#$%&*"
    while True:
        pw = "".join(secrets.choice(chars) for _ in range(length))
        if analyze(pw)[0] == 6:
            return pw


while True:
    password = input("\nEnter a test password (q to quit): ")
    if password == "q":
        break

    score, tips = analyze(password)
    strength = "Strong" if score == 6 else "Medium" if score >= 4 else "Weak"
    print(f"Strength: {strength} ({score}/6)")

    for tip in tips:
        print(" -", tip)

    if is_reused(password):
        print("Warning: You already used this password!")
    else:
        save_password(password)

    if strength != "Strong":
        print("Suggested passwords:", suggest(), "|", suggest())

db.close()
