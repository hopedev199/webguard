from flask import Flask, request, make_response, redirect
from markupsafe import escape
app = Flask(__name__)
CSRF_TOKEN = "demo-csrf-token-change-me"
def secure(resp):
    r = make_response(resp)
    r.headers["Content-Security-Policy"] = "default-src 'self'"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return r
@app.route("/")
def home():
    return secure('<h1>Test Shop</h1><a href="/search?q=phone">Search</a><br><a href="/product?id=1">Product 1</a><br><a href="/user?id=1">User 1</a><br><a href="/comment">Comment</a><br><a href="/dashboard?id=1">Dashboard</a><br><a href="/redirect?next=%2Fdashboard%3Fid%3D1">Continue</a>')
@app.route("/search")
def search():
    return secure(f"<h2>Results for: {escape(request.args.get('q',''))}</h2>")
@app.route("/product")
def product():
    pid = request.args.get("id","")
    if not pid.isdigit():
        return secure("Invalid product"), 400
    return secure(f"<h2>Product {escape(pid)}</h2> Price: $100")
@app.route("/user")
def user():
    if request.cookies.get("session") != "alice123":
        return secure("Login required"), 403
    if request.args.get("id") != "1":
        return secure("Forbidden"), 403
    return secure("Alice alice@mail.com")
@app.route("/dashboard")
def dashboard():
    if request.cookies.get("session") != "alice123":
        return secure("Login required"), 403
    if request.args.get("id","1") != "1":
        return secure("Forbidden"), 403
    return secure("Alice private balance $500")
@app.route("/comment", methods=["GET","POST"])
def comment():
    if request.method == "POST":
        if request.form.get("csrf_token") != CSRF_TOKEN:
            return secure("Invalid CSRF token"), 403
        return secure(f"<h2>Thanks {escape(request.form.get('name',''))}</h2><p>{escape(request.form.get('message',''))}</p>")
    return secure(f'<form method="POST" action="/comment"><input type="hidden" name="csrf_token" value="{CSRF_TOKEN}"><input name="name" value="test"><input name="message" value="hello"><input type="submit"></form>')

@app.route("/redirect")
def redir():
    nxt = request.args.get("next","/")
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    return redirect(nxt)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
