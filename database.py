import sqlite3

def get_db():
    conn = sqlite3.connect("crypto.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # Buat tabel kalau belum ada
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT,
            password TEXT NOT NULL
        );
    """)

    # Cek apakah kolom email sudah ada
    cursor.execute("PRAGMA table_info(users);")
    columns = [col[1] for col in cursor.fetchall()]

    # Tambah kolom email kalau belum ada (TANPA UNIQUE)
    if "email" not in columns:
        cursor.execute("ALTER TABLE users ADD COLUMN email TEXT;")
        print("Kolom email ditambahkan.")

    # Tambah UNIQUE INDEX untuk email
    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
        ON users(email);
    """)

    conn.commit()
    conn.close()
