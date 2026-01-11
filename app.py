from flask import Flask, render_template, request, redirect, session, url_for
from auth import register_user, login_user
from database import init_db
from hashing import hash_text, hash_file, ALGORITHMS
from bruteforce import (
    bruteforce_affine,
    bruteforce_caesar,
    bruteforce_vigenere
)

from stats import (
    caesar_keyspace,
    affine_keyspace,
    vigenere_keyspace,
    total_bruteforce_keyspace,
    total_algorithms
)

from cipher import (
    caesar_encrypt, caesar_decrypt,
    vigenere_encrypt, vigenere_decrypt,
    playfair_encrypt, playfair_decrypt,
    affine_encrypt, affine_decrypt,
    hill_encrypt, hill_decrypt
)

app = Flask(__name__)
app.secret_key = "ganti-ini-pake-random-string"

init_db()


# ================= HOME / INDEX =================
@app.route("/")
def index():
    if "user" not in session:
        return redirect(url_for("auth"))
    return redirect(url_for("dashboard"))


# ================= AUTH PAGE =================
@app.route("/auth", methods=["GET", "POST"])
def auth():
    mode = request.args.get("mode", "login")

    if request.method == "POST":

        # ---------- LOGIN ----------
        if request.form.get("action") == "login":
            username = request.form["username"]
            password = request.form["password"]

            user = login_user(username, password)

            if user:
                session["user"] = user["username"]
                session["email"] = user["email"]
                return redirect(url_for("dashboard"))

            return render_template(
                "auth.html",
                mode="login",
                error_login="Username / password salah!"
            )

        # ---------- REGISTER ----------
        elif request.form.get("action") == "register":
            email = request.form["email"]
            username = request.form["username"]
            password = request.form["password"]

            success = register_user(username, email, password)

            if success:
                return render_template(
                    "auth.html",
                    mode="login",
                    success_register="Berhasil mendaftar. Silakan login."
                )

            return render_template(
                "auth.html",
                mode="register",
                error_register="Username atau email sudah digunakan."
            )

    return render_template("auth.html", mode=mode)


# ================= DASHBOARD =================
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("auth"))

    algo_stats = total_algorithms()

    return render_template(
        "dashboard.html",
        user=session["user"],
        email=session["email"],
        active_page="dashboard",

        # === LIVE STATS ===
        total_algorithms=sum(algo_stats.values()),
        cipher_count=algo_stats["cipher"],
        bruteforce_keyspace=total_bruteforce_keyspace(3),
        caesar_keys=caesar_keyspace(),
        affine_keys=affine_keyspace(),
        vigenere_keys=vigenere_keyspace(3)
    )



# ================= LOGOUT =================
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth"))


# ================= HASHING MODULE =================
@app.route("/hashing", methods=["GET", "POST"])
def hashing_module():

    if "user" not in session:
        return redirect(url_for("auth"))

    result_text = None
    result_file = None
    verify_result = None

    # ---- HASH TEXT ----
    if "hash_text_btn" in request.form:
        text = request.form.get("plain_text", "")
        algo = request.form.get("algo_text")

        result_text = {
            "input": text,
            "algorithm": algo,
            "hash": hash_text(text, algo)
        }

    # ---- HASH FILE ----
    if "hash_file_btn" in request.form:
        uploaded = request.files.get("file_input")
        algo = request.form.get("algo_file")

        if uploaded:
            result_file = {
                "filename": uploaded.filename,
                "algorithm": algo,
                "hash": hash_file(uploaded, algo)
            }

    # ---- VERIFY FILE HASH ----
    if "verify_btn" in request.form:
        uploaded = request.files.get("verify_file")
        expected = request.form.get("expected_hash", "")
        algo = request.form.get("algo_verify")

        if uploaded and expected:
            computed = hash_file(uploaded, algo)

            verify_result = {
                "expected": expected.strip(),
                "computed": computed,
                "match": expected.strip().lower() == computed.lower()
            }

    return render_template(
        "hashing.html",
        user=session["user"],
        algorithms=ALGORITHMS.keys(),
        result_text=result_text,
        result_file=result_file,
        verify_result=verify_result,
        active_page="hashing"
    )

@app.route("/cipher", methods=["GET", "POST"])
def cipher_module():

    if "user" not in session:
        return redirect(url_for("auth"))

    result = None

    if request.method == "POST":
        text = request.form.get("text", "")
        cipher = request.form.get("cipher")
        mode = request.form.get("mode")

        # ===== CAESAR =====
        if cipher == "caesar":
            shift = int(request.form.get("shift", 0))
            output = (
                caesar_encrypt(text, shift)
                if mode == "encrypt"
                else caesar_decrypt(text, shift)
            )

            result = {
                "cipher": "Caesar Cipher",
                "mode": mode,
                "output": output
            }

        # ===== VIGENERE =====
        elif cipher == "vigenere":
            key = request.form.get("key", "")

            output = (
                vigenere_encrypt(text, key)
                if mode == "encrypt"
                else vigenere_decrypt(text, key)
            )

            result = {
                "cipher": "Vigenere Cipher",
                "mode": mode,
                "output": output
            }

        # ===== PLAYFAIR =====
        elif cipher == "playfair":
            key = request.form.get("key", "")

            output = (
                playfair_encrypt(text, key)
                if mode == "encrypt"
                else playfair_decrypt(text, key)
            )

            result = {
                "cipher": "Playfair Cipher",
                "mode": mode,
                "output": output
            }

        # ===== AFFINE =====
        elif cipher == "affine":
            a = int(request.form.get("a", 0))
            b = int(request.form.get("b", 0))

            output = (
                affine_encrypt(text, a, b)
                if mode == "encrypt"
                else affine_decrypt(text, a, b)
            )

            result = {
                "cipher": "Affine Cipher",
                "mode": mode,
                "output": output
            }

        # ===== HILL =====
        elif cipher == "hill":
            key = request.form.get("key", "")

            output = (
                hill_encrypt(text, key)
                if mode == "encrypt"
                else hill_decrypt(text, key)
            )

            result = {
                "cipher": "Hill Cipher (2x2)",
                "mode": mode,
                "output": output
            }

    return render_template(
        "cipher.html",
        user=session["user"],
        result=result,
        active_page="cipher"
    )


@app.route("/bruteforce", methods=["GET", "POST"])
def bruteforce_module():
    if "user" not in session:
        return redirect(url_for("auth"))

    results = None
    cipher_text = ""
    cipher_type = "affine"

    if request.method == "POST":
        cipher_text = request.form.get("cipher_text", "")
        cipher_type = request.form.get("cipher")

        if cipher_text.strip():
            if cipher_type == "caesar":
                results = bruteforce_caesar(cipher_text)

            elif cipher_type == "vigenere":
                results = bruteforce_vigenere(cipher_text, max_len=3)

            else:
                results = bruteforce_affine(cipher_text)

    return render_template(
        "bruteforce.html",
        user=session["user"],
        cipher_text=cipher_text,
        cipher_type=cipher_type,
        results=results,
        active_page="bruteforce"
    )


@app.route("/case-study")
def case_study():

    if "user" not in session:
        return redirect(url_for("auth"))

    return render_template(
        "case_study.html",
        user=session["user"],
        page_title="Case Study — School Information Security",
        page_subtitle="Cryptography Implementation in Academic Information Systems",
        active_page="case-study"
    )

if __name__ == "__main__":
    app.run(debug=True)
