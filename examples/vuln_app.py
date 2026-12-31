from flask import Flask, request, redirect
app = Flask(__name__)

@app.route("/")
def home():
    return '''
    <h1>Test Shop</h1>
    <a href="/search?q=phone">Search</a><br>
    <a href="/product?id=1">Product 1</a><br>
    <a href="/user?id=1">User 1</a><br><a href="/comment">Comment</a><br><a href="/dashboard?id=1">Dashboard</a><br><a href="/redirect?next=%2Fdashboard%3Fid%3D1">Continue</a>
    '''

@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULNERABLE: reflects input without escaping = XSS
    return f"<h2>Results for: {q}</h2>"

@app.route("/product")
def product():
    pid = request.args.get("id", "")
    # VULNERABLE simulation: SQL error on '
    if "'" in pid:
        return "You have an error in your SQL syntax; check MySQL server", 500
    return f"<h2>Product {pid}</h2> Price: $100"

@app.route("/user")
def user():
    uid = request.args.get("id", "")
    # VULNERABLE: IDOR, anyone can see any user
    users = {"1": "Alice alice@mail.com", "2": "Bob bob@mail.com", "3": "Admin admin@mail.com"}
    return users.get(uid, "not found")

@app.route("/.env")
def env():
    return "DB_PASSWORD=supersecret123\nAPI_KEY=abc123"


@app.route("/comment", methods=["GET", "POST"])
def comment():
    if request.method == "POST":
        name = request.form.get("name", "")
        msg = request.form.get("message", "")
        if "'" in name:
            return "You have an error in your SQL syntax; MySQL", 500
        return f"<h2>Thanks {name}</h2><p>{msg}</p>"
    return """<form method="POST" action="/comment"><input name="name" value="test"><input name="message" value="hello"><input type="submit"></form>"""


@app.route("/dashboard")
def dashboard():
    if request.cookies.get("session") != "alice123":
        return "Login required", 403
    uid = request.args.get("id", "1")
    data = {"1": "Alice private balance $500", "2": "Bob private balance $9000", "3": "Admin private balance $99999"}
    return data.get(uid, "not found")


@app.route("/redirect")
def redir():
    return redirect(request.args.get("next","/"))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
