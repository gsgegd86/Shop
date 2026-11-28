import hmac, json, os, secrets, sqlite3, time, threading
from collections import defaultdict
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, jsonify, session, abort, redirect, make_response

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=os.environ.get('INSECURE_COOKIES') != '1',
    MAX_CONTENT_LENGTH=25 * 1024 * 1024,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
)
ADMIN_PATH = (os.environ.get('ADMIN_PATH') or '').strip('/ ')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD') or ''
DATABASE_URL = os.environ.get('DATABASE_URL') or ''
PG = DATABASE_URL.startswith('postgres')
ADMIN_ENABLED = bool(ADMIN_PATH and ADMIN_PASSWORD and len(ADMIN_PATH) >= 12)
import re as _re
_lock = threading.Lock()

# ---------------- database (Postgres on Render, SQLite for local tests) ----------------
def db():
    if PG:
        import psycopg2
        return psycopg2.connect(DATABASE_URL)
    c = sqlite3.connect(os.environ.get('SQLITE_PATH', 'local.db'))
    return c

def q(sql):
    return sql.replace('?', '%s') if PG else sql

def run(sql, args=(), fetch=None):
    con = db()
    try:
        cur = con.cursor()
        cur.execute(q(sql), args)
        out = cur.fetchall() if fetch == 'all' else (cur.fetchone() if fetch == 'one' else None)
        con.commit()
        return out
    finally:
        con.close()

def init_db():
    run('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS attempts (k TEXT NOT NULL, t DOUBLE PRECISION NOT NULL)')

def kv_get(k):
    r = run('SELECT v FROM kv WHERE k=?', (k,), 'one')
    return json.loads(r[0]) if r else None

def kv_set(k, v):
    run('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v=excluded.v', (k, json.dumps(v, ensure_ascii=False)))

def all_orders():
    rows = run('SELECT data FROM orders ORDER BY created DESC', (), 'all')
    return [json.loads(r[0]) for r in rows]

init_db()

# ---------------- helpers ----------------
hits = defaultdict(list)
def limited(key, n, window):
    now = time.time()
    try:
        run('DELETE FROM attempts WHERE t < ?', (now - 86400,))
        r = run('SELECT COUNT(*) FROM attempts WHERE k=? AND t>?', (key, now - window), 'one')
        if r and r[0] >= n:
            return True
        run('INSERT INTO attempts (k, t) VALUES (?, ?)', (key, now))
        return False
    except Exception:
        pass
    with _lock:
        hits[key] = [t for t in hits[key] if now - t < window]
        if len(hits[key]) >= n:
            return True
        hits[key].append(now)
    return False

def ip():
    return (request.headers.get('X-Forwarded-For', request.remote_addr or '').split(',')[0]).strip()

def current_user():
    uid = session.get('uid')
    if not uid: return None
    r = run('SELECT data FROM users WHERE id=?', (uid,), 'one')
    if not r:
        session.pop('uid', None); return None
    u = json.loads(r[0]); u['id'] = uid
    return u

def public_user(u):
    return {'id': u.get('id'), 'name': u['name'], 'email': u['email'], 'phone': u.get('phone', ''), 'address': u.get('address', '')} if u else None

def boot_json(extra=None):
    d = {'settings': kv_get('settings'), 'products': kv_get('products'), 'user': public_user(current_user())}
    if extra: d.update(extra)
    return json.dumps(d, ensure_ascii=False).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')

@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['Referrer-Policy'] = 'same-origin'
    r.headers['X-Frame-Options'] = 'SAMEORIGIN'
    if request.path.startswith('/api') or (ADMIN_PATH and request.path.startswith('/' + ADMIN_PATH)):
        r.headers['Cache-Control'] = 'no-store'
        r.headers['X-Robots-Tag'] = 'noindex, nofollow'
    return r

def clean(s, n):
    return str(s or '').strip()[:n]

# ---------------- public ----------------
@app.get('/')
def shop():
    return render_template('shop.html', boot=boot_json())

def safe_next(n):
    n = n or '/'
    return n if n.startswith('/') and not n.startswith('//') and '\\' not in n else '/'

@app.get('/login')
def login_page():
    if current_user(): return redirect(safe_next(request.args.get('next')))
    return render_template('account.html', mode='login', next=safe_next(request.args.get('next')))

@app.get('/signup')
def signup_page():
    if current_user(): return redirect(safe_next(request.args.get('next')))
    return render_template('account.html', mode='signup', next=safe_next(request.args.get('next')))

@app.post('/api/signup')
def api_signup():
    if limited('signup:' + ip(), 10, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    d = request.get_json(silent=True) or {}
    name, email, phone = clean(d.get('name'), 80), clean(d.get('email'), 120).lower(), clean(d.get('phone'), 30)
    pw = str(d.get('password') or '')
    if len(name) < 2: return jsonify(error='اكتب اسمك'), 400
    if not _re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email): return jsonify(error='البريد الإلكتروني غير صحيح'), 400
    if len(_re.sub(r'\D', '', phone)) < 8: return jsonify(error='رقم الهاتف غير صحيح'), 400
    if len(pw) < 8 or len(pw) > 200: return jsonify(error='كلمة المرور لازم تكون 8 أحرف على الأقل'), 400
    if run('SELECT 1 FROM users WHERE email=?', (email,), 'one'):
        return jsonify(error='البريد ده مسجل بالفعل، سجّل دخول'), 409
    uid = 'U-' + secrets.token_hex(6)
    data = {'name': name, 'email': email, 'phone': phone, 'address': '', 'pw': generate_password_hash(pw, method='pbkdf2:sha256'), 'createdAt': time.strftime('%Y-%m-%d %H:%M', time.gmtime(time.time() + 2 * 3600))}
    try:
        run('INSERT INTO users (id, email, data, created) VALUES (?, ?, ?, ?)', (uid, email, json.dumps(data, ensure_ascii=False), time.time()))
    except Exception:
        return jsonify(error='البريد ده مسجل بالفعل، سجّل دخول'), 409
    session['uid'] = uid; session.permanent = True
    return jsonify(ok=True)

@app.post('/api/login')
def api_login():
    d = request.get_json(silent=True) or {}
    email = clean(d.get('email'), 120).lower()
    if limited('ulogin:' + ip(), 15, 900) or limited('ulogin:' + email, 8, 900):
        return jsonify(error='محاولات كثيرة، انتظر 15 دقيقة'), 429
    r = run('SELECT id, data FROM users WHERE email=?', (email,), 'one')
    ok = False
    if r:
        ok = check_password_hash(json.loads(r[1]).get('pw', ''), str(d.get('password') or ''))
    if not ok:
        time.sleep(1)
        return jsonify(error='البريد أو كلمة المرور غير صحيحة'), 401
    session['uid'] = r[0]; session.permanent = True
    return jsonify(ok=True)

@app.post('/api/logout')
def api_logout():
    session.pop('uid', None)
    return jsonify(ok=True)

@app.post('/api/admin-entry')
def admin_entry():
    if not ADMIN_ENABLED: abort(404)
    if request.headers.get('X-Requested-With') != 'shop': abort(403)
    if limited('login:' + ip(), 8, 900):
        return jsonify(error='محاولات كثيرة، انتظر 15 دقيقة'), 429
    pw = str((request.get_json(silent=True) or {}).get('password') or '')
    if hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode()):
        session['admin'] = True; session.permanent = True
        return jsonify(url='/' + ADMIN_PATH + '/')
    time.sleep(1)
    return jsonify(error='كلمة المرور غير صحيحة'), 401

@app.post('/api/rate')
def rate_product():
    if limited('rate:' + ip(), 30, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user = current_user()
    if not user:
        return jsonify(error='سجّل دخول الأول عشان تقيّم', login=True), 401
    d = request.get_json(silent=True) or {}
    pid = clean(d.get('productId'), 80)
    try:
        stars = int(d.get('stars'))
    except Exception:
        stars = 0
    if stars < 1 or stars > 5:
        return jsonify(error='التقييم من 1 إلى 5 نجوم'), 400
    products = kv_get('products') or []
    p = next((x for x in products if x.get('id') == pid), None)
    if not p:
        return jsonify(error='المنتج غير موجود'), 404
    ratings = p.setdefault('ratings', [])
    uid = user['id']
    for r in ratings:
        if r.get('userId') == uid:
            r['stars'] = stars; r['name'] = user['name']; r['ts'] = time.time()
            break
    else:
        ratings.append({'userId': uid, 'name': user['name'], 'stars': stars, 'ts': time.time()})
    kv_set('products', products)
    cnt = len(ratings)
    avg = round(sum(int(r.get('stars', 0)) for r in ratings) / cnt, 1)
    return jsonify(ok=True, avg=avg, count=cnt)

@app.get('/api/state')
def state():
    return jsonify({'settings': kv_get('settings'), 'products': kv_get('products'), 'user': public_user(current_user())})

@app.get('/healthz')
def health():
    return 'ok'

@app.get('/robots.txt')
def robots():
    return 'User-agent: *\nAllow: /\n', 200, {'Content-Type': 'text/plain'}

@app.post('/api/orders')
def create_order():
    if limited('order:' + ip(), 20, 3600):
        return jsonify(error='طلبات كثيرة، حاول لاحقاً'), 429
    user = current_user()
    if not user:
        return jsonify(error='لازم تسجل دخول الأول عشان تشتري', login=True), 401
    d = request.get_json(silent=True) or {}
    name, phone, addr = clean(d.get('customerName'), 120), clean(d.get('phone'), 30), clean(d.get('address'), 400)
    if not name or not phone or not addr:
        return jsonify(error='يرجى إدخال الاسم والهاتف والعنوان'), 400
    catalog = {p['id']: p for p in (kv_get('products') or [])}
    items, total = [], 0
    for it in (d.get('items') or [])[:50]:
        p = catalog.get(it.get('productId'))
        try: qty = int(it.get('qty'))
        except Exception: continue
        if not p or qty < 1 or qty > 99: continue
        items.append({'productId': p['id'], 'name': p['name'], 'price': p['price'], 'qty': qty})
        total += p['price'] * qty
    if not items:
        return jsonify(error='السلة فارغة أو المنتجات غير متاحة'), 400
    for _ in range(10):
        oid = 'ORD-' + str(secrets.randbelow(900000) + 100000)
        if not run('SELECT 1 FROM orders WHERE id=?', (oid,), 'one'): break
    now = time.time()
    stamp = time.strftime('%Y-%m-%d %H:%M', time.gmtime(now + 2 * 3600))
    order = {'id': oid, 'customerName': name, 'phone': phone, 'address': addr, 'items': items, 'total': total, 'status': 'pending', 'createdAt': stamp, 'userId': user['id'], 'email': user['email']}
    run('INSERT INTO orders (id, data, created) VALUES (?, ?, ?)', (oid, json.dumps(order, ensure_ascii=False), now))
    try:
        user.pop('id', None); user['address'] = addr; user['phone'] = phone
        run('UPDATE users SET data=? WHERE email=?', (json.dumps(user, ensure_ascii=False), user['email']))
    except Exception: pass
    return jsonify(id=oid)

# ---------------- hidden admin ----------------
def authed():
    return session.get('admin') is True

def need_admin():
    if not ADMIN_ENABLED: abort(404)
    if not authed(): return jsonify(error='unauthorized'), 401
    if request.method != 'GET' and request.headers.get('X-Requested-With') != 'shop': abort(403)
    return None

if ADMIN_ENABLED:
    base = '/' + ADMIN_PATH

    @app.get(base)
    @app.get(base + '/')
    def admin_page():
        if not authed():
            return render_template('login.html', base=base, error=request.args.get('e'))
        return render_template('admin.html', base=base, boot=boot_json({'orders': all_orders()}))

    @app.post(base + '/login')
    def admin_login():
        k = 'login:' + ip()
        if limited(k, 8, 900):
            return 'محاولات كثيرة، انتظر 15 دقيقة', 429
        pw = request.form.get('password', '')
        if hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode()):
            session.clear(); session.permanent = True; session['admin'] = True
            hits.pop(k, None)
            r = make_response('', 303); r.headers['Location'] = base + '/'; return r
        time.sleep(1)
        r = make_response('', 303); r.headers['Location'] = base + '/?e=1'; return r

    @app.post(base + '/logout')
    def admin_logout():
        session.clear(); return jsonify(ok=True)

    @app.get(base + '/api/orders')
    def a_orders():
        e = need_admin()
        return e or jsonify(orders=all_orders())

    @app.put(base + '/api/catalog')
    def a_catalog():
        e = need_admin()
        if e: return e
        d = request.get_json(silent=True) or {}
        if not isinstance(d.get('products'), list) or not isinstance(d.get('settings'), dict):
            return jsonify(error='bad data'), 400
        kv_set('settings', d['settings']); kv_set('products', d['products'])
        return jsonify(ok=True)

    @app.put(base + '/api/orders/<oid>')
    def a_order_put(oid):
        e = need_admin()
        if e: return e
        r = run('SELECT data FROM orders WHERE id=?', (oid,), 'one')
        if not r: return jsonify(error='not found'), 404
        o = json.loads(r[0]); d = request.get_json(silent=True) or {}
        if d.get('status') in ('pending', 'accepted', 'delivered', 'rejected'): o['status'] = d['status']
        for k, n in (('customerName', 120), ('phone', 30), ('address', 400)):
            if k in d: o[k] = clean(d[k], n)
        run('UPDATE orders SET data=? WHERE id=?', (json.dumps(o, ensure_ascii=False), oid))
        return jsonify(ok=True)

    @app.get(base + '/api/users')
    def a_users():
        e = need_admin()
        if e: return e
        counts = {}
        for o in all_orders():
            c = counts.setdefault(o.get('userId'), [0, 0]); c[0] += 1; c[1] += o.get('total', 0)
        out = []
        for uid, data, created in run('SELECT id, data, created FROM users ORDER BY created DESC', (), 'all'):
            u = json.loads(data); u.pop('pw', None)
            c = counts.get(uid, [0, 0])
            out.append({'id': uid, 'name': u['name'], 'email': u['email'], 'phone': u.get('phone', ''), 'address': u.get('address', ''), 'createdAt': u.get('createdAt', ''), 'orders': c[0], 'spent': c[1]})
        return jsonify(users=out)

    @app.delete(base + '/api/users/<uid>')
    def a_user_del(uid):
        e = need_admin()
        if e: return e
        run('DELETE FROM users WHERE id=?', (uid,))
        return jsonify(ok=True)

    @app.delete(base + '/api/orders/<oid>')
    def a_order_del(oid):
        e = need_admin()
        if e: return e
        run('DELETE FROM orders WHERE id=?', (oid,))
        return jsonify(ok=True)

if __name__ == '__main__':
    app.run(port=int(os.environ.get('PORT', 8000)))
