import os
import re
import secrets
import threading
from datetime import datetime
from functools import wraps

from flask import Flask, abort, flash, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
USERS = os.path.join(DATA, "users.txt")
ORDERS = os.path.join(DATA, "orders.txt")
os.makedirs(DATA, exist_ok=True)
lock = threading.Lock()

app = Flask(__name__, template_folder=BASE, static_folder=None)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

PARTS = [
    {"id": "cpu", "name": "Processor", "price": 18500, "job": "Runs instructions for every program.", "tip": "Match the socket to your motherboard."},
    {"id": "gpu", "name": "Graphics card", "price": 32000, "job": "Draws games, video and 3D scenes.", "tip": "Check case length and power supply wattage."},
    {"id": "ram", "name": "Memory 16 GB", "price": 4800, "job": "Holds what you are working on right now.", "tip": "Buy a matched pair of the right DDR type."},
    {"id": "ssd", "name": "SSD 1 TB", "price": 6200, "job": "Stores your system, apps and files.", "tip": "NVMe drives need an M.2 slot."},
    {"id": "mobo", "name": "Motherboard", "price": 12500, "job": "Connects all the parts together.", "tip": "Choose the chipset and size first."},
    {"id": "psu", "name": "Power supply 650 W", "price": 5500, "job": "Feeds stable power to each part.", "tip": "Look for an 80 Plus rating."},
]


@app.route("/static/<filename>", endpoint="static")
def static_files(filename):
    if filename not in {"style.css", "logo.svg", "favicon.svg"}:
        abort(404)
    return send_from_directory(BASE, filename)


def load_users():
    if not os.path.exists(USERS):
        return {}
    with open(USERS, encoding="utf-8") as f:
        return dict(line.rstrip("\n").split("\t", 1) for line in f if "\t" in line)


def append(path, *fields):
    with open(path, "a", encoding="utf-8") as f:
        f.write("\t".join(fields) + "\n")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def check_csrf():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400)


@app.context_processor
def inject_csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    return {"csrf": session["csrf"]}


def sign_in(name):
    session.clear()
    session["user"] = name


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("username", "").strip().lower()
        stored = load_users().get(name)
        if stored and check_password_hash(stored, request.form.get("password", "")):
            sign_in(name)
            return redirect(url_for("home"))
        flash("Wrong username or password.")
    return render_template("login.html", register=False)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if not re.fullmatch(r"[a-z0-9_]{3,20}", name):
            flash("Username needs 3 to 20 letters, numbers or underscores.")
        elif len(password) < 8:
            flash("Password needs at least 8 characters.")
        else:
            with lock:
                if name not in load_users():
                    append(USERS, name, generate_password_hash(password))
                    sign_in(name)
                    return redirect(url_for("home"))
            flash("That username is taken.")
    return render_template("login.html", register=True)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def home():
    return render_template("home.html", parts=PARTS)


@app.route("/about")
@login_required
def about():
    return render_template("about.html")


@app.route("/shop", methods=["GET", "POST"])
@login_required
def shop():
    if request.method == "POST":
        items, total = [], 0
        for part in PARTS:
            qty = request.form.get(part["id"], 0, type=int)
            if 0 < qty <= 10:
                items.append(f"{part['id']}x{qty}")
                total += qty * part["price"]
        if items:
            with lock:
                append(ORDERS, datetime.now().isoformat(timespec="seconds"), session["user"], ",".join(items), str(total))
            flash(f"Order saved. Total ₹{total:,}.")
        else:
            flash("Set a quantity for at least one part.")
        return redirect(url_for("shop"))
    return render_template("shop.html", parts=PARTS)


if __name__ == "__main__":
    app.run(port=8080)
