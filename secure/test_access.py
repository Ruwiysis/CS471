"""Part 4 test: access control + logging. Run inside secure/:  python test_access.py"""
import os
for f in ("notes.db", "security.log"):
    if os.path.exists(f):
        os.remove(f)
import app as A
A.init_db()
c1, c2, anon = (A.app.test_client() for _ in range(3))
results = []
def check(name, cond):
    results.append(cond); print(("PASS  " if cond else "FAIL  ") + name)
def to_login(r): return r.status_code == 302 and r.headers["Location"].endswith("/login")

for path in ("/notes", "/add", "/note/1"):
    check(f"Anonymous GET {path} -> login", to_login(anon.get(path)))
check("Anonymous POST /delete/1 -> login", to_login(anon.post("/delete/1")))

for c, u in ((c1, "userA"), (c2, "userB")):
    c.post("/register", data={"username": u, "password": "Secret123"})
anon.post("/login", data={"username": "userA", "password": "WRONGPASS1"})
c1.post("/login", data={"username": "userA", "password": "Secret123"})
c2.post("/login", data={"username": "userB", "password": "Secret123"})

c1.post("/add", data={"title": "A note", "content": "TOPSECRET-A <script>alert(1)</script>"})
c2.post("/add", data={"title": "B note", "content": "TOPSECRET-B"})
check("A views own note 1 (200)", c1.get("/note/1").status_code == 200)
check("XSS payload escaped in secure view", b"<script>alert(1)</script>" not in c1.get("/note/1").data
      and b"&lt;script&gt;" in c1.get("/note/1").data)
check("A views B's note 2 -> 403", c1.get("/note/2").status_code == 403)
check("A deletes B's note 2 -> 403", c1.post("/delete/2").status_code == 403)
check("B's note 2 still exists", c2.get("/note/2").status_code == 200)
check("B views A's note 1 -> 403", c2.get("/note/1").status_code == 403)
check("B deletes A's note 1 -> 403", c2.post("/delete/1").status_code == 403)
check("Missing note -> 404", c1.get("/note/999").status_code == 404)
check("A's list shows only A's notes", b"B note" not in c1.get("/notes").data)
check("A deletes own note 1", c1.post("/delete/1").status_code == 302)
check("Deleted note now 404", c1.get("/note/1").status_code == 404)

log = open("security.log").read()
check("Log: failed login recorded", "LOGIN_FAILED" in log)
check("Log: successful login recorded", "LOGIN_SUCCESS" in log)
check("Log: denied view + delete recorded", "ACCESS_DENIED_VIEW" in log and "ACCESS_DENIED_DELETE" in log)
check("Log: no passwords", "Secret123" not in log and "WRONGPASS1" not in log)
check("Log: no note content", "TOPSECRET" not in log and "script" not in log)
print("\n==== security.log ====\n" + log)
print(f"{sum(results)}/{len(results)} passed")
