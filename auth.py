from argon2 import PasswordHasher
from database import get_db

ph = PasswordHasher()

def register_user(username, email, password):
    conn = get_db()
    cursor = conn.cursor()

    hashed = ph.hash(password)

    try:
        cursor.execute("""
            INSERT INTO users (username, email, password)
            VALUES (?, ?, ?)
        """, (username, email, hashed))
        conn.commit()
        return True
    except Exception as e:
        print("Register error:", e)
        return False


def login_user(username_or_email, password):
    conn = get_db()
    cursor = conn.cursor()

    # Bisa login pakai username atau email
    cursor.execute("""
        SELECT * FROM users 
        WHERE username=? OR email=?
    """, (username_or_email, username_or_email))

    user = cursor.fetchone()

    if user is None:
        return None

    try:
        ph.verify(user["password"], password)
        return user
    except:
        return None
