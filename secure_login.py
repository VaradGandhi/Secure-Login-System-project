from flask import Flask, request, redirect, session, render_template_string
from flask_bcrypt import Bcrypt
import sqlite3

app = Flask(__name__)
app.secret_key = "supersecretkey"

bcrypt = Bcrypt(app)

# -----------------------------
# DATABASE SETUP
# -----------------------------

conn = sqlite3.connect("users.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)
""")

conn.commit()
conn.close()

# -----------------------------
# REGISTER PAGE
# -----------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        # Hash Password
        hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

        try:
            conn = sqlite3.connect("users.db")
            cursor = conn.cursor()

            # SQL Injection Protection
            cursor.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hashed_password)
            )

            conn.commit()
            conn.close()

            return redirect("/login")

        except:
            return "<h3>User already exists!</h3>"

    return render_template_string("""

    <html>
    <head>
        <title>Register</title>
    </head>

    <body style="font-family: Arial; text-align:center; margin-top:100px;">

        <h1>Register</h1>

        <form method="POST">

            <input type="text"
                   name="username"
                   placeholder="Username"
                   required>
            <br><br>

            <input type="password"
                   name="password"
                   placeholder="Password"
                   required>
            <br><br>

            <button type="submit">Register</button>

        </form>

        <br>

        <a href="/login">Already have an account?</a>

    </body>
    </html>

    """)

# -----------------------------
# LOGIN PAGE
# -----------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        # Protected Query
        cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user and bcrypt.check_password_hash(user[2], password):

            session["user"] = username

            return redirect("/dashboard")

        else:
            return "<h3>Invalid Username or Password</h3>"

    return render_template_string("""

    <html>
    <head>
        <title>Login</title>
    </head>

    <body style="font-family: Arial; text-align:center; margin-top:100px;">

        <h1>Login</h1>

        <form method="POST">

            <input type="text"
                   name="username"
                   placeholder="Username"
                   required>
            <br><br>

            <input type="password"
                   name="password"
                   placeholder="Password"
                   required>
            <br><br>

            <button type="submit">Login</button>

        </form>

        <br>

        <a href="/register">Create New Account</a>

    </body>
    </html>

    """)

# -----------------------------
# DASHBOARD
# -----------------------------

@app.route("/dashboard")
def dashboard():

    if "user" in session:

        return render_template_string(f"""

        <html>
        <head>
            <title>Dashboard</title>
        </head>

        <body style="font-family: Arial; text-align:center; margin-top:100px;">

            <h1>Welcome {session['user']} ✅</h1>

            <p>Login Successful</p>

            <a href="/logout">
                <button>Logout</button>
            </a>

        </body>
        </html>

        """)

    return redirect("/login")

# -----------------------------
# LOGOUT
# -----------------------------

@app.route("/logout")
def logout():

    session.pop("user", None)

    return redirect("/login")

# -----------------------------
# RUN SERVER
# -----------------------------

if __name__ == "__main__":
    app.run(debug=True)