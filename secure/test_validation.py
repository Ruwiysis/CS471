"""Input-validation, SQL-injection and password-hash tests. Run inside secure/:  python test_validation.py"""
import os, sqlite3
for f in ("notes.db", "security.log"):
    if os.path.exists(f): os.remove(f)
import app as A
A.init_db()
c = A.app.test_client()
res = []
def check(name, cond): res.append(cond); print(("PASS  " if cond else "FAIL  ") + name)
def post(url, data, cl=c): return cl.post(url, data=data, follow_redirects=True).get_data(as_text=True)

check("Empty username/password rejected", "required" in post("/register", {"username": "", "password": ""}))
check("Short username rejected", "3-30" in post("/register", {"username": "ab", "password": "Secret123"}))
check("Long username (31) rejected", "3-30" in post("/register", {"username": "a"*31, "password": "Secret123"}))
check("Short password rejected", "8-128" in post("/register", {"username": "tester", "password": "short"}))
check("Quote / SQL injection in username rejected", "letters, numbers" in post("/register", {"username": "x' OR '1'='1", "password": "Secret123"}))
check("Valid account created", "Account created" in post("/register", {"username": "tester", "password": "Secret123"}))
check("SQL injection login fails", "Wrong username" in post("/login", {"username": "' OR '1'='1' --", "password": "' OR '1'='1"}))
c.post("/login", data={"username": "tester", "password": "Secret123"})
check("Empty note rejected", "required" in post("/add", {"title": "", "content": ""}))
check("Long title (101) rejected", "at most 100" in post("/add", {"title": "t"*101, "content": "x"}))
check("Long content (2001) rejected", "at most 2000" in post("/add", {"title": "t", "content": "x"*2001}))
check("Note with quote stored safely", "Note saved" in post("/add", {"title": "It's", "content": "'; DROP TABLE notes;--"}))
db = sqlite3.connect("notes.db")
check("notes table still exists after injection attempt", db.execute("select count(*) from notes").fetchone()[0] == 1)
h = db.execute("select password_hash from users where username='tester'").fetchone()[0]
print("stored value:", h[:40] + "...")
check("Stored password is a hash, not plain text", h != "Secret123" and h.startswith(("scrypt:", "pbkdf2:")))
print(f"\n{sum(res)}/{len(res)} passed")
