import hmac, json, os, secrets, sqlite3, time, threading
from collections import defaultdict
from flask import Flask, render_template, request, jsonify, session, abort, make_response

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
    with _lock:
        hits[key] = [t for t in hits[key] if now - t < window]
        if len(hits[key]) >= n:
            return True
        hits[key].append(now)
    return False

def ip():
    return (request.headers.get('X-Forwarded-For', request.remote_addr or '').split(',')[0]).strip()

def boot_json(extra=None):
    d = {'settings': kv_get('settings'), 'products': kv_get('products')}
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

@app.get('/api/state')
def state():
    return jsonify({'settings': kv_get('settings'), 'products': kv_get('products')})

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
    order = {'id': oid, 'customerName': name, 'phone': phone, 'address': addr, 'items': items, 'total': total, 'status': 'pending', 'createdAt': stamp}
    run('INSERT INTO orders (id, data, created) VALUES (?, ?, ?)', (oid, json.dumps(order, ensure_ascii=False), now))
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

    @app.delete(base + '/api/orders/<oid>')
    def a_order_del(oid):
        e = need_admin()
        if e: return e
        run('DELETE FROM orders WHERE id=?', (oid,))
        return jsonify(ok=True)

if __name__ == '__main__':
    app.run(port=int(os.environ.get('PORT', 8000)))
