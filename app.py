import base64, binascii, hmac, json, os, secrets, sqlite3, time, threading
from collections import defaultdict
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, jsonify, session, abort, redirect, make_response, Response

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
import re as _re, hashlib as _hl
_lock = threading.Lock()
MAX_FILE_BYTES = 15 * 1024 * 1024  # decoded size limit for any uploaded file

STATUS_LABELS = {
    'pending_payment': 'بانتظار الدفع',
    'under_review': 'قيد مراجعة الدفع',
    'paid': 'تم قبول الدفع',
    'in_progress': 'قيد التنفيذ',
    'shipped': 'تم الشحن',
    'delivered': 'تم التسليم',
    'completed': 'مكتمل',
    'rejected': 'مرفوض',
    'cancelled': 'ملغي',
    'pending': 'قيد المراجعة',
    'accepted': 'مقبول',
}

# ---------------- database (Postgres on Vercel/Neon, SQLite for local tests) ----------------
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
    run('CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, blob TEXT NOT NULL, kind TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS notifs (id TEXT PRIMARY KEY, uid TEXT NOT NULL, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS dl_tokens (token TEXT PRIMARY KEY, order_id TEXT NOT NULL, product_id TEXT, exp DOUBLE PRECISION NOT NULL, uses INTEGER NOT NULL DEFAULT 0)')

def kv_get(k):
    r = run('SELECT v FROM kv WHERE k=?', (k,), 'one')
    return json.loads(r[0]) if r else None

def kv_set(k, v):
    run('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v=excluded.v', (k, json.dumps(v, ensure_ascii=False)))

def admin_auth_row():
    try:
        a = kv_get('admin_auth') or {}
    except Exception:
        a = {}
    return a if isinstance(a, dict) else {}

def admin_pw_ok(pw):
    """Admin password check: stored hash first, ADMIN_PASSWORD env as recovery."""
    pw = pw or ''
    h = admin_auth_row().get('hash')
    if h:
        try:
            if check_password_hash(h, pw):
                return True
        except Exception:
            pass
    return bool(ADMIN_PASSWORD) and hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode())

def set_admin_pw(pw):
    kv_set('admin_auth', {'hash': generate_password_hash(pw), 'updated': time.time()})

def restore_stock(o):
    """Give back reserved stock when an order is cancelled or rejected."""
    if o.get('stockRestored'):
        return
    try:
        prods = kv_get('products') or []
        by = {p.get('id'): p for p in prods if isinstance(p, dict)}
        touched = False
        for it in o.get('items', []):
            pr = by.get(it.get('productId'))
            if not pr or pr.get('stock') in (None, ''):
                continue
            try:
                pr['stock'] = int(pr['stock']) + int(it.get('qty') or 0)
                touched = True
            except Exception:
                pass
        if touched:
            kv_set('products', prods)
    except Exception:
        pass
    o['stockRestored'] = True

def all_orders():
    rows = run('SELECT data FROM orders ORDER BY created DESC', (), 'all')
    return [json.loads(r[0]) for r in rows]

def get_order(oid):
    r = run('SELECT data FROM orders WHERE id=?', (oid,), 'one')
    return json.loads(r[0]) if r else None

def save_order(o):
    run('UPDATE orders SET data=? WHERE id=?', (json.dumps(o, ensure_ascii=False), o['id']))

def add_notif(uid, title, body='', order_id=None):
    nid = 'N-' + secrets.token_hex(8)
    data = {'title': title, 'body': body, 'orderId': order_id, 'read': False, 'ts': time.time()}
    run('INSERT INTO notifs (id, uid, data, created) VALUES (?, ?, ?, ?)', (nid, uid, json.dumps(data, ensure_ascii=False), time.time()))

def user_notifs(uid):
    rows = run('SELECT id, data FROM notifs WHERE uid=? ORDER BY created DESC LIMIT 50', (uid,), 'all')
    out = []
    for rid, d in rows:
        n = json.loads(d); n['id'] = rid; out.append(n)
    return out

def save_file(name, mime, raw, kind):
    fid = 'F-' + secrets.token_hex(8)
    run('INSERT INTO files (id, name, mime, size, blob, kind, created) VALUES (?, ?, ?, ?, ?, ?, ?)',
        (fid, name[:120], mime[:80], len(raw), base64.b64encode(raw).decode(), kind, time.time()))
    return fid

def get_file(fid):
    r = run('SELECT name, mime, size, blob FROM files WHERE id=?', (fid,), 'one')
    if not r: return None
    return {'name': r[0], 'mime': r[1], 'size': r[2], 'raw': base64.b64decode(r[3])}

def parse_data_url(s, allow_any=False):
    """Decode a data URL -> (mime, raw) or (None, None)."""
    if not isinstance(s, str) or not s.startswith('data:'):
        return None, None
    try:
        head, b64 = s.split(',', 1)
        mime = head[5:].split(';')[0] or 'application/octet-stream'
        raw = base64.b64decode(b64)
    except (ValueError, binascii.Error):
        return None, None
    ok_mime = mime.startswith('image/') or (allow_any and mime in ('application/pdf', 'application/zip', 'application/x-zip-compressed', 'text/plain', 'application/octet-stream'))
    if not ok_mime or len(raw) > MAX_FILE_BYTES or not raw:
        return None, None
    return mime, raw

def issue_tokens(order):
    """Create expiring download tokens for every digital item in an approved order."""
    products = {p['id']: p for p in (kv_get('products') or [])}
    dls = order.setdefault('downloads', [])
    for it in order.get('items', []):
        p = products.get(it.get('productId'))
        if not p or p.get('type', 'physical') != 'digital':
            continue
        if any(d.get('productId') == p['id'] for d in dls):
            continue
        if not (p.get('files') or p.get('secretLink')):
            continue
        tok = secrets.token_urlsafe(24)
        exp = time.time() + 30 * 86400
        run('INSERT INTO dl_tokens (token, order_id, product_id, exp, uses) VALUES (?, ?, ?, ?, 0)',
            (tok, order['id'], p['id'], exp))
        dls.append({'token': tok, 'productId': p['id'], 'name': p['name'], 'exp': exp})
    return dls

def public_order(o):
    """Order shape safe to show its owner."""
    dls = []
    for d in o.get('downloads', []):
        dls.append({'token': d['token'], 'productId': d['productId'], 'name': d['name'], 'exp': d['exp']})
    files = [{'fileId': f.get('fileId'), 'name': f.get('name')} for f in o.get('deliveryFiles', [])]
    return {
        'id': o['id'], 'items': o.get('items', []), 'total': o.get('total', 0),
        'shipping': o.get('shipping', 0), 'status': o.get('status'), 'statusLabel': STATUS_LABELS.get(o.get('status'), o.get('status')),
        'history': o.get('history', []), 'createdAt': o.get('createdAt'),
        'paymentMethod': o.get('paymentMethod'), 'hasReceipt': bool(o.get('receipt')),
        'paymentNote': o.get('paymentNote', ''), 'deliveryNote': o.get('deliveryNote', ''),
        'serviceNotes': o.get('serviceNotes', ''), 'hasBrief': bool(o.get('brief')),
        'downloads': dls, 'deliveryFiles': files,
        'deliveryChannel': o.get('deliveryChannel', 'site'), 'deliveryContact': o.get('deliveryContact', ''),
        'deliveryItems': [{'text': x.get('text', ''), 'fileId': x.get('fileId'), 'name': x.get('name'), 'mime': x.get('mime'), 'ts': x.get('ts')} for x in o.get('deliveryItems', [])],
        'kind': o.get('kind', 'physical'),
    }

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

def public_settings(s):
    """Settings as served to visitors: payment details yes, secrets never."""
    out = dict(s or {})
    out.pop('notify', None)   # SMTP passwords / bot tokens must never reach a visitor
    return out

def boot_json(extra=None, full=False):
    try:
        summ, latest = reviews_summary()
    except Exception:
        summ, latest = {}, []
    st = settings_all()
    if not full:
        st = public_settings(st)
    d = {'settings': st, 'products': kv_get('products'), 'user': public_user(current_user()),
         'reviews': summ, 'testimonials': latest, 'base': PUBLIC_BASE()}
    if extra: d.update(extra)
    return json.dumps(d, ensure_ascii=False).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')

@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['Referrer-Policy'] = 'same-origin'
    r.headers['X-Frame-Options'] = 'SAMEORIGIN'
    if request.path.startswith('/static/') and request.args.get('v'):
        r.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    if request.path.startswith('/api') or request.path.startswith('/dl') or (ADMIN_PATH and request.path.startswith('/' + ADMIN_PATH)):
        r.headers['Cache-Control'] = 'no-store'
        r.headers['X-Robots-Tag'] = 'noindex, nofollow'
    return r

def clean(s, n):
    return str(s or '').strip()[:n]

# ---------------- public ----------------
@app.get('/')
def shop():
    return render_template('shop.html', boot=boot_json(), settings=settings_all(), base=PUBLIC_BASE())

@app.get('/my')
def my_page():
    if not current_user():
        return redirect('/login?next=/my')
    return render_template('my.html', boot=boot_json())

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
    if admin_pw_ok(pw):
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
    return jsonify({'settings': public_settings(kv_get('settings')), 'products': kv_get('products'), 'user': public_user(current_user())})

@app.get('/healthz')
def health():
    return 'ok'

@app.get('/robots.txt')
def robots():
    txt = 'User-agent: *\nAllow: /\nDisallow: /my\nDisallow: /api/\nDisallow: /dl/\n'
    txt += '\nSitemap: %s/sitemap.xml\n' % PUBLIC_BASE()
    return txt, 200, {'Content-Type': 'text/plain'}

# ---------------- checkout & orders (buyer) ----------------
def payment_methods():
    s = kv_get('settings') or {}
    pm = s.get('payments') or {}
    out = {}
    for key in ('vodafone', 'instapay', 'crypto'):
        m = pm.get(key) or {}
        if m.get('enabled'):
            out[key] = m
    return out

@app.post('/api/orders')
def create_order():
    if limited('order:' + ip(), 20, 3600):
        return jsonify(error='طلبات كثيرة، حاول لاحقاً'), 429
    user = current_user()
    if not user:
        return jsonify(error='لازم تسجل دخول الأول عشان تشتري', login=True), 401
    d = request.get_json(silent=True) or {}
    name, phone = clean(d.get('customerName'), 120), clean(d.get('phone'), 30)
    addr, gov = clean(d.get('address'), 400), clean(d.get('governorate'), 60)
    method = clean(d.get('paymentMethod'), 30)
    notes = clean(d.get('serviceNotes'), 1000)
    dch = clean(d.get('deliveryChannel'), 12)
    if dch not in ('site', 'telegram', 'whatsapp'): dch = 'site'
    dcontact = clean(d.get('deliveryContact'), 80)
    if dch != 'site' and not dcontact:
        return jsonify(error='اكتب يوزر تيليجرام أو رقم واتساب للتسليم'), 400
    if not name or not phone:
        return jsonify(error='يرجى إدخال الاسم والهاتف'), 400
    catalog = {p['id']: p for p in (kv_get('products') or [])}
    items, total, kinds = [], 0, set()
    for it in (d.get('items') or [])[:50]:
        p = catalog.get(it.get('productId'))
        try: qty = int(it.get('qty'))
        except Exception: continue
        if not p or qty < 1 or qty > 99: continue
        ptype = p.get('type') or 'physical'
        if ptype not in ('digital', 'service', 'physical'):
            ptype = 'physical'
        items.append({'productId': p['id'], 'name': p['name'], 'price': p['price'], 'qty': qty, 'type': ptype})
        total += p['price'] * qty
        kinds.add(ptype)
    for it in items:
        pr = catalog.get(it['productId']) or {}
        st = pr.get('stock')
        if st in (None, ''):
            continue
        try:
            st = int(st)
        except Exception:
            continue
        if st < it['qty']:
            return jsonify(error='الكمية المطلوبة من "%s" مش متاحة حالياً' % pr.get('name', '')), 400
    if not items:
        return jsonify(error='السلة فارغة أو المنتجات غير متاحة'), 400
    has_physical = 'physical' in kinds
    if has_physical and not addr:
        return jsonify(error='يرجى إدخال العنوان لتوصيل المنتجات المادية'), 400
    methods = payment_methods()
    if not methods:
        return jsonify(error='الدفع غير متاح حالياً، حاول لاحقاً'), 400
    if method not in methods:
        return jsonify(error='اختار طريقة دفع صحيحة'), 400
    settings = kv_get('settings') or {}
    ship_cfg = settings.get('shipping') or {}
    shipping = 0
    if has_physical and ship_cfg.get('enabled', True):
        try: shipping = max(0, int(ship_cfg.get('flat') or 0))
        except Exception: shipping = 0
    kind = 'mixed'
    if kinds == {'digital'}: kind = 'digital'
    elif kinds == {'service'}: kind = 'service'
    elif kinds == {'physical'}: kind = 'physical'
    for _ in range(10):
        oid = 'ORD-' + str(secrets.randbelow(900000) + 100000)
        if not run('SELECT 1 FROM orders WHERE id=?', (oid,), 'one'): break
    now = time.time()
    stamp = time.strftime('%Y-%m-%d %H:%M', time.gmtime(now + 2 * 3600))
    order = {
        'id': oid, 'customerName': name, 'phone': phone, 'address': addr, 'governorate': gov,
        'items': items, 'total': total + shipping, 'shipping': shipping, 'kind': kind,
        'paymentMethod': method, 'serviceNotes': notes, 'deliveryChannel': dch, 'deliveryContact': dcontact,
        'status': 'pending_payment', 'history': [{'status': 'pending_payment', 'ts': now, 'note': ''}],
        'createdAt': stamp, 'userId': user['id'], 'email': user['email'],
    }
    run('INSERT INTO orders (id, data, created) VALUES (?, ?, ?)', (oid, json.dumps(order, ensure_ascii=False), now))
    try:
        prods = kv_get('products') or []
        touched = False
        for pr in prods:
            if not isinstance(pr, dict):
                continue
            it = next((x for x in items if x['productId'] == pr.get('id')), None)
            if not it or pr.get('stock') in (None, ''):
                continue
            try:
                pr['stock'] = max(0, int(pr['stock']) - it['qty'])
                touched = True
            except Exception:
                pass
        if touched:
            kv_set('products', prods)
    except Exception:
        pass
    try:
        run('DELETE FROM carts WHERE uid=?', (user['id'],))
    except Exception:
        pass
    try:
        notify_owner('طلب جديد %s' % oid,
                     'العميل: %s\nالهاتف: %s\nطريقة الدفع: %s\nالتسليم: %s %s\nالمنتجات: %s' % (
                         name, phone, method, {'site': 'على الموقع', 'telegram': 'تيليجرام', 'whatsapp': 'واتساب'}[dch], dcontact, '، '.join('%s ×%d' % (i['name'], i['qty']) for i in items)),
                     order)
    except Exception:
        pass
    try:
        user.pop('id', None); user['address'] = addr; user['phone'] = phone
        run('UPDATE users SET data=? WHERE email=?', (json.dumps(user, ensure_ascii=False), user['email']))
    except Exception: pass
    return jsonify(id=oid, total=total + shipping, shipping=shipping)

def own_order(oid):
    user = current_user()
    if not user: return None, None
    o = get_order(oid)
    if not o or o.get('userId') != user['id']: return user, None
    return user, o

@app.get('/api/my')
def api_my():
    user = current_user()
    if not user:
        return jsonify(error='unauthorized', login=True), 401
    rows = run('SELECT data FROM orders WHERE data LIKE ? ORDER BY created DESC LIMIT 100', ('%' + user['id'] + '%',), 'all')
    orders = []
    for r in rows:
        o = json.loads(r[0])
        if o.get('userId') == user['id']:
            orders.append(public_order(o))
    return jsonify(orders=orders, notifs=user_notifs(user['id']), methods=payment_methods())

@app.post('/api/notifs/read')
def notifs_read():
    user = current_user()
    if not user: return jsonify(error='unauthorized'), 401
    for rid, d in run('SELECT id, data FROM notifs WHERE uid=?', (user['id'],), 'all'):
        n = json.loads(d)
        if not n.get('read'):
            n['read'] = True
            run('UPDATE notifs SET data=? WHERE id=?', (json.dumps(n, ensure_ascii=False), rid))
    return jsonify(ok=True)

@app.get('/api/orders/<oid>/delivery/<fid>')
def buyer_delivery_file(oid, fid):
    user, o = own_order(oid)
    if not o: abort(404)
    allowed = {x.get('fileId') for x in o.get('deliveryItems', [])} | {x.get('fileId') for x in o.get('deliveryFiles', [])}
    if fid not in allowed: abort(404)
    f = get_file(fid)
    if not f: abort(404)
    name = next((x.get('name') for x in o.get('deliveryItems', []) if x.get('fileId') == fid), 'file') or 'file'
    disp = 'inline' if f['mime'].startswith('image/') or f['mime'] == 'application/pdf' else 'attachment'
    return Response(f['raw'], content_type=f['mime'], headers={'Content-Disposition': '%s; filename*=UTF-8\'\'%s' % (disp, _urlparse.quote(name)), 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, no-store'})


@app.post('/api/orders/<oid>/receipt')
def upload_receipt(oid):
    if limited('receipt:' + ip(), 20, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user, o = own_order(oid)
    if not user: return jsonify(error='unauthorized', login=True), 401
    if not o: return jsonify(error='الطلب غير موجود'), 404
    if o.get('status') not in ('pending_payment', 'rejected', 'under_review'):
        return jsonify(error='لا يمكن رفع إيصال لهذا الطلب الآن'), 400
    d = request.get_json(silent=True) or {}
    mime, raw = parse_data_url(d.get('image'))
    note = clean(d.get('note'), 600)
    sender = clean(d.get('sender'), 120)
    txn = clean(d.get('txn'), 200)
    if not raw and not (note or sender or txn):
        return jsonify(error='أضف إثبات الدفع: نص (رقم العملية أو اسم المرسل) أو صورة أو الاثنين'), 400
    rec = {'sender': sender, 'txn': txn, 'note': note, 'ts': time.time()}
    if raw:
        rec['fileId'] = save_file('receipt-' + oid + '.jpg', mime, raw, 'receipt')
    o['receipt'] = rec
    o['status'] = 'under_review'
    o.setdefault('history', []).append({'status': 'under_review', 'ts': time.time(), 'note': 'تم رفع إثبات الدفع'})
    save_order(o)
    try:
        notify_owner('إثبات دفع جديد للطلب %s' % oid,
                     'العميل: %s\nالمرسل: %s\nرقم العملية: %s\nملاحظة: %s' % (o.get('customerName', ''), sender, txn, note), o)
    except Exception:
        pass
    return jsonify(ok=True)

@app.post('/api/orders/<oid>/brief')
def upload_brief(oid):
    if limited('brief:' + ip(), 20, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user, o = own_order(oid)
    if not user: return jsonify(error='unauthorized', login=True), 401
    if not o: return jsonify(error='الطلب غير موجود'), 404
    d = request.get_json(silent=True) or {}
    notes = clean(d.get('notes'), 1000)
    if notes:
        o['serviceNotes'] = notes
    fname = clean(d.get('name'), 120) or 'brief'
    if d.get('file'):
        mime, raw = parse_data_url(d.get('file'), allow_any=True)
        if not raw:
            return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
        fid = save_file('brief-' + oid + '-' + fname, mime, raw, 'brief')
        o['brief'] = {'fileId': fid, 'name': fname, 'ts': time.time()}
    save_order(o)
    return jsonify(ok=True)

@app.post('/api/orders/<oid>/cancel')
def cancel_order(oid):
    user, o = own_order(oid)
    if not user: return jsonify(error='unauthorized', login=True), 401
    if not o: return jsonify(error='الطلب غير موجود'), 404
    if o.get('status') != 'pending_payment':
        return jsonify(error='لا يمكن إلغاء الطلب بعد بدء المراجعة'), 400
    o['status'] = 'cancelled'
    o.setdefault('history', []).append({'status': 'cancelled', 'ts': time.time(), 'note': 'ألغاه العميل'})
    restore_stock(o)
    save_order(o)
    return jsonify(ok=True)

# ---------------- secure digital delivery ----------------
DL_PAGE = '''<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>تحميل مشترياتك</title><script src="https://cdn.tailwindcss.com"></script>
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;700;900&display=swap" rel="stylesheet">
<style>body{font-family:'Cairo',sans-serif}</style></head>
<body class="bg-zinc-950 text-white min-h-screen flex items-center justify-center p-4">
<div class="w-full max-w-md bg-zinc-900 border border-zinc-800 rounded-3xl p-6 space-y-4">
<div class="text-center space-y-1"><div class="text-3xl">📦</div><h1 class="font-black text-lg">__TITLE__</h1>
<p class="text-xs text-zinc-400">رابط خاص بك — لا تشاركه مع أحد. صالح حتى __EXP__</p></div>
__BODY__
</div></body></html>'''

@app.get('/dl/<token>')
def download_page(token):
    if limited('dl:' + ip(), 60, 3600):
        return 'محاولات كثيرة، حاول لاحقاً', 429
    r = run('SELECT order_id, product_id, exp, uses FROM dl_tokens WHERE token=?', (clean(token, 120),), 'one')
    if not r or r[2] < time.time():
        abort(404)
    order_id, pid, exp, uses = r
    o = get_order(order_id)
    if not o or o.get('status') not in ('paid', 'in_progress', 'shipped', 'delivered', 'completed'):
        abort(404)
    products = {p['id']: p for p in (kv_get('products') or [])}
    p = products.get(pid) or {}

    def hesc(x):
        return str(x or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')

    title = hesc(p.get('name', 'مشترياتك'))
    parts = []
    for f in (p.get('files') or []):
        parts.append('<a href="/dl/%s/f/%s" class="block w-full text-center bg-rose-600 hover:bg-rose-500 rounded-2xl py-3 font-black text-sm transition-colors">⬇️ تحميل %s</a>' % (token, f.get('fileId'), hesc(f.get('name', 'الملف'))))
    if p.get('secretLink'):
        safe = hesc(p['secretLink'])
        parts.append('<div class="bg-zinc-800 rounded-2xl p-4 space-y-2"><p class="text-xs text-zinc-400 font-bold">رابطك الخاص:</p>'
                     '<a href="%s" target="_blank" rel="noopener" class="block break-all text-emerald-400 font-bold text-sm underline">%s</a></div>'
                     % (safe, safe))
    dn = o.get('deliveryNote')
    if dn:
        parts.append('<p class="text-xs text-zinc-300 bg-zinc-800 rounded-2xl p-3">%s</p>' % hesc(dn))
    if not parts:
        parts.append('<p class="text-center text-sm text-zinc-400">لا توجد ملفات مرفقة بعد، تواصل مع الدعم.</p>')
    exp_s = time.strftime('%Y-%m-%d', time.gmtime(exp + 2 * 3600))
    page = DL_PAGE.replace('__TITLE__', title).replace('__EXP__', exp_s).replace('__BODY__', '\n'.join(parts))
    return Response(page, content_type='text/html; charset=utf-8')

@app.get('/dl/<token>/f/<fid>')
def download_file(token, fid):
    if limited('dl:' + ip(), 60, 3600):
        return 'محاولات كثيرة، حاول لاحقاً', 429
    r = run('SELECT order_id, product_id, exp, uses FROM dl_tokens WHERE token=?', (clean(token, 120),), 'one')
    if not r or r[2] < time.time():
        abort(404)
    order_id, pid, exp, uses = r
    o = get_order(order_id)
    if not o or o.get('status') not in ('paid', 'in_progress', 'shipped', 'delivered', 'completed'):
        abort(404)
    products = {p['id']: p for p in (kv_get('products') or [])}
    p = products.get(pid) or {}
    match = next((f for f in (p.get('files') or []) if f.get('fileId') == fid), None)
    if not match:
        abort(404)
    if uses >= 60:
        return 'انتهت عدد مرات التحميل المتاحة، تواصل مع الدعم', 410
    run('UPDATE dl_tokens SET uses=? WHERE token=?', (uses + 1, token))
    f = get_file(fid)
    if not f: abort(404)
    return Response(f['raw'], content_type=f['mime'], headers={
        'Content-Disposition': 'attachment; filename*=UTF-8\'\'%s' % (match.get('name') or f['name']).replace('%', '%25').replace('"', '')
    })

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
        return render_template('admin.html', base=base, boot=boot_json({'orders': all_orders()}, full=True))

    @app.post(base + '/login')
    def admin_login():
        k = 'login:' + ip()
        if limited(k, 8, 900):
            return 'محاولات كثيرة، انتظر 15 دقيقة', 429
        pw = request.form.get('password', '')
        if admin_pw_ok(pw):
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
        try:
            old = {x.get('id'): x for x in (kv_get('products') or []) if isinstance(x, dict)}
            for x in d['products']:
                o = old.get(x.get('id')) if isinstance(x, dict) else None
                if o and o.get('aiExplain') and not x.get('aiExplain'):
                    x['aiExplain'] = o['aiExplain']; x['aiSrc'] = o.get('aiSrc')
            ai_fill_explanations(d['products'], limit=3)
        except Exception:
            pass
        kv_set('settings', d['settings']); kv_set('products', d['products'])
        return jsonify(ok=True)

    @app.post(base + '/api/password')
    def a_password():
        e = need_admin()
        if e: return e
        d = request.get_json(silent=True) or {}
        old, new = d.get('old') or '', d.get('new') or ''
        if not admin_pw_ok(old):
            time.sleep(1)
            return jsonify(error='كلمة المرور الحالية غلط'), 400
        if len(new) < 8:
            return jsonify(error='كلمة المرور الجديدة لازم 8 حروف على الأقل'), 400
        set_admin_pw(new)
        return jsonify(ok=True)

    @app.put(base + '/api/orders/<oid>')
    def a_order_put(oid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: return jsonify(error='not found'), 404
        d = request.get_json(silent=True) or {}
        st = d.get('status')
        note = clean(d.get('note'), 400)
        changed = False
        if st in STATUS_LABELS and st != o.get('status'):
            o['status'] = st
            o.setdefault('history', []).append({'status': st, 'ts': time.time(), 'note': note})
            if st in ('cancelled', 'rejected'):
                restore_stock(o)
            changed = True
        for k, n in (('customerName', 120), ('phone', 30), ('address', 400)):
            if k in d: o[k] = clean(d[k], n)
        if 'deliveryNote' in d:
            o['deliveryNote'] = clean(d.get('deliveryNote'), 600)
        if changed:
            uid = o.get('userId')
            if uid:
                label = STATUS_LABELS.get(st, st)
                body = note or ''
                add_notif(uid, 'تحديث طلبك %s: %s' % (o['id'], label), body, o['id'])
            manual = o.get('deliveryChannel') in ('telegram', 'whatsapp') or kv_get('deliveryMode') == 'manual'
            if st == 'paid' and not manual:
                issue_tokens(o)
                kinds = {it.get('type') for it in o.get('items', [])}
                if kinds and kinds <= {'digital'}:
                    o['status'] = 'completed'
                    o.setdefault('history', []).append({'status': 'completed', 'ts': time.time(), 'note': 'تم التسليم الرقمي تلقائياً'})
        save_order(o)
        if changed and o.get('email'):
            try:
                if st in ('paid', 'completed', 'delivered') and o.get('downloads'):
                    links = '\n'.join('%s — %s/dl/%s' % (d.get('name', ''), PUBLIC_BASE(), d.get('token')) for d in o.get('downloads', []))
                    email_buyer(o['email'], 'طلبك %s جاهز للتحميل' % o['id'],
                                'أهلاً %s،\nتم تأكيد الدفع لطلبك %s.\nروابط التحميل:\n%s\n\nالروابط خاصة بك، من فضلك متشاركهاش.\n%s' % (
                                    o.get('customerName', ''), o['id'], links, PUBLIC_BASE()),
                                '<div dir="rtl" style="font-family:Cairo,Arial,sans-serif;font-size:15px;line-height:1.9">'
                                '<p>أهلاً %s،</p><p>تم تأكيد الدفع لطلبك <b>%s</b>.</p><ul>%s</ul>'
                                '<p style="color:#666;font-size:13px">الروابط خاصة بك، من فضلك متشاركهاش.</p></div>' % (
                                    _html.escape(o.get('customerName', '')), o['id'],
                                    ''.join('<li><a href="%s/dl/%s">%s</a></li>' % (PUBLIC_BASE(), d.get('token'), _html.escape(d.get('name', ''))) for d in o.get('downloads', []))))
                else:
                    email_buyer(o['email'], 'تحديث طلبك %s' % o['id'],
                                'أهلاً %s،\nحالة طلبك %s بقت: %s\n%s' % (o.get('customerName', ''), o['id'], STATUS_LABELS.get(st, st), note or ''))
            except Exception:
                pass
        return jsonify(ok=True, order=public_order(o) | {'receipt': o.get('receipt'), 'brief': o.get('brief'), 'deliveryFiles': o.get('deliveryFiles', [])})

    @app.post(base + '/api/orders/<oid>/deliver-file')
    def a_order_deliver_file(oid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: return jsonify(error='not found'), 404
        d = request.get_json(silent=True) or {}
        mime, raw = parse_data_url(d.get('file'), allow_any=True)
        if not raw:
            return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
        fname = clean(d.get('name'), 120) or 'delivery'
        fid = save_file('delivery-' + oid + '-' + fname, mime, raw, 'delivery')
        o.setdefault('deliveryFiles', []).append({'fileId': fid, 'name': fname, 'ts': time.time()})
        save_order(o)
        return jsonify(ok=True, fileId=fid)

    @app.get(base + '/api/orders/<oid>/file/<fid>')
    def a_order_file(oid, fid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: abort(404)
        allowed = {f.get('fileId') for f in o.get('deliveryFiles', [])}
        if o.get('receipt', {}).get('fileId'): allowed.add(o['receipt']['fileId'])
        if o.get('brief', {}).get('fileId'): allowed.add(o['brief']['fileId'])
        if fid not in allowed: abort(404)
        f = get_file(fid)
        if not f: abort(404)
        return Response(f['raw'], content_type=f['mime'])

    @app.get(base + '/api/files')
    def a_files():
        e = need_admin()
        if e: return e
        rows = run("SELECT id, name, mime, size, created FROM files WHERE kind='product' ORDER BY created DESC", (), 'all')
        return jsonify(files=[{'id': r[0], 'name': r[1], 'mime': r[2], 'size': r[3], 'created': r[4]} for r in rows])

    @app.post(base + '/api/files')
    def a_file_up():
        e = need_admin()
        if e: return e
        if limited('fup:' + ip(), 40, 3600):
            return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
        d = request.get_json(silent=True) or {}
        mime, raw = parse_data_url(d.get('file'), allow_any=True)
        if not raw:
            return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
        fname = clean(d.get('name'), 120) or 'file'
        fid = save_file(fname, mime, raw, 'product')
        return jsonify(ok=True, id=fid, name=fname, size=len(raw))

    @app.get(base + '/api/files/<fid>/raw')
    def a_file_raw(fid):
        e = need_admin()
        if e: return e
        f = get_file(fid)
        if not f: abort(404)
        return Response(f['raw'], content_type=f['mime'], headers={'Content-Disposition': 'inline; filename=f'})

    @app.delete(base + '/api/files/<fid>')
    def a_file_del(fid):
        e = need_admin()
        if e: return e
        products = kv_get('products') or []
        for p in products:
            p['files'] = [f for f in (p.get('files') or []) if f.get('fileId') != fid]
        kv_set('products', products)
        run('DELETE FROM files WHERE id=?', (fid,))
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


# =====================================================================
# v5: legal pages, reviews, notifications, abandoned carts, SEO, images
# =====================================================================
import smtplib, ssl as _ssl, urllib.request as _urlreq, urllib.parse as _urlparse, html as _html

DEFAULT_LEGAL = {
    'updated': '2026-11-28',
    'terms': '''## من نحن
هذا المتجر يبيع منتجات وخدمات رقمية ومادية. باستخدامك للموقع أو إتمام أي طلب فإنك توافق على الشروط الموضحة في هذه الصفحة.

## الطلبات والدفع
- الطلب يعتبر مؤكداً بعد إتمام الدفع وتأكيد الإدارة له.
- طرق الدفع المتاحة تظهر لك في صفحة إتمام الطلب، وبيانات التحويل تظهر بعد تأكيد الطلب.
- لازم ترفع إثبات الدفع (صورة أو نص أو الاثنين) عشان نراجع طلبك.
- الأسعار بالجنيه المصري وشاملة أي رسوم موضحة في صفحة الطلب.

## التسليم
- المنتجات الرقمية: بتتسلم تلقائياً بعد تأكيد الدفع، من صفحة "مشترياتي" أو على بريدك الإلكتروني.
- الخدمات: التنفيذ بيبدأ بعد تأكيد الدفع، وبيتم التسليم خلال المدة المتفق عليها.
- المنتجات المادية: الشحن لكل المحافظات، ومدة التوصيل من 2 إلى 5 أيام عمل.

## الاستخدام العادل
- ممنوع إعادة بيع أو مشاركة الملفات والروابط الرقمية مع أي شخص آخر.
- روابط التحميل خاصة بك وصالحة لمدة محددة، وأي مشاركة لها بتعرض الرابط للإلغاء.''',
    'privacy': '''## البيانات اللي بنجمعها
- بيانات الحساب: الاسم، البريد الإلكتروني، رقم الهاتف.
- بيانات الطلب: المنتجات، العنوان (للمنتجات المادية)، وبيانات إثبات الدفع.
- بيانات تقنية بسيطة: نوع المتصفح والجهاز لتحسين تجربتك.

## استخدام البيانات
- تنفيذ طلباتك والتواصل معك بخصوصها.
- إرسال تحديثات حالة الطلب وإشعارات التسليم.
- تحسين المتجر وخدمة العملاء.

## حماية البيانات
- كلمات المرور مشفّرة ولا يمكن لأي شخص الاطلاع عليها.
- بيانات الدفع (أرقام المحافظ أو الحسابات) بتظهر لك في صفحة الطلب فقط.
- مش بنبيع أو نشارك بياناتك مع أي طرف ثالث لأغراض تسويقية.

## حقوقك
تقدر تطلب حذف حسابك وبياناتك في أي وقت من صفحة التواصل، وسيتم الحذف خلال مدة معقولة.''',
    'refund': '''## سياسة الاسترجاع والاستبدال
- المنتجات الرقمية: بعد التسليم لا يمكن استرجاعها، إلا لو الملف تالف أو غير مطابق للوصف، وفي الحالة دي بنستبدله أو نرجّع المبلغ بالكامل.
- الخدمات: تقدر تلغي قبل بدء التنفيذ وتسترد المبلغ كاملاً. بعد بدء التنفيذ بيتم الاتفاق على نسبة الاسترداد حسب الشغل المنجز.
- المنتجات المادية: الاستبدال أو الاسترجاع خلال 14 يوم من الاستلام لو المنتج بحالته الأصلية وبعلبته.

## إجراءات الاسترجاع
- تواصل معنا من صفحة التواصل أو واتساب برقم طلبك.
- مراجعة الطلب خلال 48 ساعة.
- رد المبلغ على نفس وسيلة الدفع خلال 5 إلى 10 أيام عمل.''',
}

DEFAULT_SEO = {
    'title': '',
    'description': 'متجر إلكتروني للمنتجات والخدمات الرقمية — تسليم فوري بعد تأكيد الدفع، دفع آمن بفودافون كاش وانستاباي وكريبتو، ودعم مباشر على واتساب.',
    'keywords': 'متجر إلكتروني, منتجات رقمية, تسليم فوري, فودافون كاش, انستاباي, تصميمات, بوتات, كورسات',
    'ogImage': '',
}

DEFAULT_NOTIFY = {
    'email': {'enabled': False, 'provider': 'smtp', 'to': '', 'host': 'smtp.gmail.com', 'port': 587, 'user': '', 'pass': '', 'from': '', 'apikey': ''},
    'whatsapp': {'enabled': False, 'phone': '', 'apikey': ''},
    'telegram': {'enabled': False, 'token': '', 'chat': ''},
    'buyerEmails': True,
}

DEFAULT_CONTACT = {'whatsapp': '', 'email': '', 'instagram': '', 'facebook': '', 'tiktok': ''}


DEFAULT_STORE = {
    'storeName': 'متجري',
    'storeLogo': '',
    'theme': 'red-black',
    'announcement': 'تسليم فوري للمنتجات الرقمية بعد تأكيد الدفع • دفع آمن ومتابعة مباشرة',
    'heroHeadline': 'منتجات وخدمات رقمية <span class="text-theme-primary">تسليم فوري</span> بعد تأكيد الدفع',
}


def settings_all():
    """Settings merged with the v5 defaults so old rows keep working."""
    s = kv_get('settings') or {}
    for k, v in DEFAULT_STORE.items():
        s.setdefault(k, v)
    s.setdefault('legal', DEFAULT_LEGAL)
    s.setdefault('seo', DEFAULT_SEO)
    s.setdefault('notify', DEFAULT_NOTIFY)
    s.setdefault('contact', DEFAULT_CONTACT)
    s.setdefault('payments', {})
    s.setdefault('shipping', {'enabled': True, 'flat': 0})
    for k, v in DEFAULT_LEGAL.items():
        s['legal'].setdefault(k, v)
    for k, v in DEFAULT_SEO.items():
        s['seo'].setdefault(k, v)
    for ch, cfg in DEFAULT_NOTIFY.items():
        if isinstance(cfg, dict):
            cur = s['notify'].setdefault(ch, {})
            for k2, v2 in cfg.items():
                cur.setdefault(k2, v2)
        else:
            s['notify'].setdefault(ch, cfg)
    for k, v in DEFAULT_CONTACT.items():
        s['contact'].setdefault(k, v)
    return s


def init_db_v5():
    run('CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, pid TEXT NOT NULL, uid TEXT NOT NULL, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS carts (uid TEXT PRIMARY KEY, data TEXT NOT NULL, updated DOUBLE PRECISION NOT NULL)')
    run('CREATE TABLE IF NOT EXISTS mail_log (id TEXT PRIMARY KEY, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')

init_db_v5()


# ---------------- email / notification engine ----------------
def _smtp_send(cfg, to_addr, subject, body_text, body_html=None):
    host = (cfg.get('host') or 'smtp.gmail.com').strip()
    try:
        port = int(cfg.get('port') or 587)
    except Exception:
        port = 587
    user = (cfg.get('user') or '').strip()
    pw = (cfg.get('pass') or '').strip()
    frm = (cfg.get('from') or user or '').strip()
    if not (host and user and pw and frm and to_addr):
        raise ValueError('بيانات SMTP ناقصة')
    from email.message import EmailMessage
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = frm
    msg['To'] = to_addr
    msg.set_content(body_text or '')
    if body_html:
        msg.add_alternative(body_html, subtype='html')
    if port == 465:
        ctx = _ssl.create_default_context()
        with smtplib.SMTP_SSL(host, port, timeout=15, context=ctx) as srv:
            srv.login(user, pw)
            srv.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as srv:
            srv.starttls(context=_ssl.create_default_context())
            srv.login(user, pw)
            srv.send_message(msg)


def _resend_send(cfg, to_addr, subject, body_text, body_html=None):
    key = (cfg.get('apikey') or '').strip()
    frm = (cfg.get('from') or 'onboarding@resend.dev').strip()
    if not key:
        raise ValueError('مفتاح Resend مطلوب')
    payload = json.dumps({'from': frm, 'to': [to_addr], 'subject': subject,
                          'text': body_text or '', 'html': body_html or None}).encode()
    req = _urlreq.Request('https://api.resend.com/emails', data=payload,
                          headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'})
    with _urlreq.urlopen(req, timeout=15) as r:
        if r.status >= 300:
            raise ValueError('Resend HTTP %s' % r.status)


def send_email(cfg, to_addr, subject, body_text, body_html=None):
    if (cfg.get('provider') or 'smtp') == 'resend':
        return _resend_send(cfg, to_addr, subject, body_text, body_html)
    return _smtp_send(cfg, to_addr, subject, body_text, body_html)


def _wa_send(cfg, text):
    phone = _re.sub(r'\D', '', cfg.get('phone') or '')
    key = (cfg.get('apikey') or '').strip()
    if not (phone and key):
        raise ValueError('رقم الواتساب أو المفتاح ناقص')
    u = 'https://api.callmebot.com/whatsapp.php?phone=%s&text=%s&apikey=%s' % (phone, _urlparse.quote(text), key)
    with _urlreq.urlopen(u, timeout=15) as r:
        r.read(200)


def _tg_send(cfg, text):
    token = (cfg.get('token') or '').strip()
    chat = (cfg.get('chat') or '').strip()
    if not (token and chat):
        raise ValueError('توكن البوت أو الشات ناقص')
    data = _urlparse.urlencode({'chat_id': chat, 'text': text, 'parse_mode': 'HTML'}).encode()
    with _urlreq.urlopen('https://api.telegram.org/bot%s/sendMessage' % token, data=data, timeout=15) as r:
        r.read(300)


def log_notify(channel, ok, title, err=''):
    try:
        log = kv_get('notify_log') or []
        log.insert(0, {'ts': time.time(), 'channel': channel, 'ok': bool(ok), 'title': title[:120], 'error': str(err)[:200]})
        kv_set('notify_log', log[:30])
    except Exception:
        pass


def notify_owner(title, body, order=None):
    """Send a new-order / payment notification to the store owner on every enabled channel."""
    s = settings_all()
    n = s.get('notify') or {}
    store = s.get('storeName') or 'المتجر'
    text = '🔔 %s\n%s' % (title, body)
    if order:
        text += '\nرقم الطلب: %s\nالإجمالي: %s ج.م' % (order.get('id'), order.get('total'))
    em = n.get('email') or {}
    if em.get('enabled') and em.get('to'):
        try:
            send_email(em, em['to'], '%s — %s' % (store, title), text,
                       '<div dir="rtl" style="font-family:Cairo,Arial,sans-serif;white-space:pre-line;font-size:15px">%s</div>' % _html.escape(text))
            log_notify('email', True, title)
        except Exception as e:
            log_notify('email', False, title, e)
    wa = n.get('whatsapp') or {}
    if wa.get('enabled'):
        try:
            _wa_send(wa, text); log_notify('whatsapp', True, title)
        except Exception as e:
            log_notify('whatsapp', False, title, e)
    tg = n.get('telegram') or {}
    if tg.get('enabled'):
        try:
            _tg_send(tg, _html.escape(text)); log_notify('telegram', True, title)
        except Exception as e:
            log_notify('telegram', False, title, e)


def email_buyer(to_addr, subject, text, html=None):
    s = settings_all()
    n = s.get('notify') or {}
    if not n.get('buyerEmails', True) or not to_addr:
        return
    em = n.get('email') or {}
    if not em.get('enabled'):
        return
    try:
        send_email(em, to_addr, subject, text, html)
        log_notify('buyer-email', True, subject)
    except Exception as e:
        log_notify('buyer-email', False, subject, e)


def money(v):
    try:
        return '{:,.0f}'.format(float(v))
    except Exception:
        return str(v)



# ---------------- reviews ----------------
def review_rows(pid=None, only_approved=True):
    if pid:
        rows = run('SELECT id, data FROM reviews WHERE pid=? ORDER BY created DESC LIMIT 200', (pid,), 'all')
    else:
        rows = run('SELECT id, data FROM reviews ORDER BY created DESC LIMIT 500', (), 'all')
    out = []
    for rid, d in rows:
        r = json.loads(d); r['id'] = rid
        if only_approved and r.get('status') != 'approved':
            continue
        out.append(r)
    return out


def reviews_summary():
    """{pid: {avg, count}} for the whole catalog, plus the newest 6 approved reviews."""
    summ, latest = {}, []
    for r in review_rows():
        s = summ.setdefault(r['pid'], {'avg': 0, 'count': 0, 'sum': 0})
        s['sum'] += int(r.get('stars') or 0); s['count'] += 1
        latest.append(r)
    for v in summ.values():
        v['avg'] = round(v['sum'] / v['count'], 1) if v['count'] else 0
        v.pop('sum', None)
    return summ, latest[:6]


def purchased_product(uid, pid):
    for r in run('SELECT data FROM orders ORDER BY created DESC LIMIT 300', (), 'all'):
        o = json.loads(r[0])
        if o.get('userId') != uid:
            continue
        if o.get('status') not in ('paid', 'in_progress', 'shipped', 'delivered', 'completed', 'accepted'):
            continue
        if any(it.get('productId') == pid for it in o.get('items', [])):
            return o['id']
    return None


@app.get('/api/reviews/<pid>')
def api_reviews(pid):
    rows = review_rows(clean(pid, 80))
    return jsonify(reviews=[{'name': r.get('name', 'عميل'), 'stars': r.get('stars'), 'text': r.get('text', ''), 'ts': r.get('ts')} for r in rows[:60]])


@app.post('/api/reviews')
def api_review_create():
    if limited('review:' + ip(), 20, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    user = current_user()
    if not user:
        return jsonify(error='سجّل دخول الأول', login=True), 401
    d = request.get_json(silent=True) or {}
    pid = clean(d.get('productId'), 80)
    try:
        stars = int(d.get('stars'))
    except Exception:
        stars = 0
    text = clean(d.get('text'), 800)
    if stars < 1 or stars > 5:
        return jsonify(error='التقييم من 1 إلى 5 نجوم'), 400
    products = kv_get('products') or []
    if not any(p.get('id') == pid for p in products):
        return jsonify(error='المنتج غير موجود'), 404
    oid = purchased_product(user['id'], pid)
    if not oid:
        return jsonify(error='التقييم متاح للعملاء اللي اشتروا المنتج فقط'), 403
    data = {'pid': pid, 'uid': user['id'], 'name': user['name'], 'stars': stars, 'text': text,
            'orderId': oid, 'status': 'approved', 'ts': time.time()}
    old = run('SELECT id FROM reviews WHERE pid=? AND uid=?', (pid, user['id']), 'one')
    if old:
        run('UPDATE reviews SET data=? WHERE id=?', (json.dumps(data, ensure_ascii=False), old[0]))
    else:
        run('INSERT INTO reviews (id, pid, uid, data, created) VALUES (?, ?, ?, ?, ?)',
            ('R-' + secrets.token_hex(8), pid, user['id'], json.dumps(data, ensure_ascii=False), time.time()))
    # legacy rating mirror (used by older admin screens)
    for p in products:
        if p.get('id') == pid:
            ratings = [r for r in (p.get('ratings') or []) if r.get('userId') != user['id']]
            ratings.append({'userId': user['id'], 'name': user['name'], 'stars': stars, 'ts': time.time()})
            p['ratings'] = ratings
    kv_set('products', products)
    return jsonify(ok=True)


# ---------------- abandoned carts ----------------
@app.post('/api/cart')
def api_cart_save():
    user = current_user()
    if not user:
        return jsonify(ok=False), 200
    d = request.get_json(silent=True) or {}
    items = []
    for it in (d.get('items') or [])[:40]:
        try:
            qty = int(it.get('qty'))
        except Exception:
            continue
        pid = clean(it.get('productId'), 80)
        if pid and 1 <= qty <= 99:
            items.append({'productId': pid, 'qty': qty})
    if not items:
        run('DELETE FROM carts WHERE uid=?', (user['id'],))
        return jsonify(ok=True, cleared=True)
    data = {'items': items, 'email': user.get('email', ''), 'name': user.get('name', ''), 'reminded': 0}
    run('INSERT INTO carts (uid, data, updated) VALUES (?, ?, ?) ON CONFLICT (uid) DO UPDATE SET data=excluded.data, updated=excluded.updated',
        (user['id'], json.dumps(data, ensure_ascii=False), time.time()))
    return jsonify(ok=True)


def cart_rows():
    catalog = {p['id']: p for p in (kv_get('products') or [])}
    out = []
    for uid, d, upd in run('SELECT uid, data, updated FROM carts ORDER BY updated DESC LIMIT 200', (), 'all'):
        c = json.loads(d)
        items = []
        for it in c.get('items', []):
            p = catalog.get(it['productId'])
            if not p:
                continue
            items.append({'productId': p['id'], 'name': p['name'], 'price': p.get('price', 0), 'qty': it['qty'], 'image': p.get('mainImage', '')})
        if not items:
            continue
        out.append({'uid': uid, 'name': c.get('name', ''), 'email': c.get('email', ''), 'items': items,
                    'total': sum(i['price'] * i['qty'] for i in items), 'updated': upd, 'reminded': c.get('reminded', 0)})
    return out


def send_cart_reminder(c, manual=True):
    s = settings_all()
    store = s.get('storeName') or 'المتجر'
    lines = '\n'.join('• %s × %d — %s ج.م' % (i['name'], i['qty'], money(i['price'] * i['qty'])) for i in c['items'])
    text = ('أهلاً %s،\nسلة مشترياتك في %s مستنياك:\n%s\nالإجمالي: %s ج.م\n\nكمّل طلبك من هنا: %s/\n'
            % (c.get('name') or 'عميلنا العزيز', store, lines, money(c['total']), PUBLIC_BASE()))
    html = ('<div dir="rtl" style="font-family:Cairo,Arial,sans-serif;font-size:15px;line-height:1.9">'
            '<p>أهلاً %s،</p><p>سلة مشترياتك في <b>%s</b> مستنياك:</p><ul>%s</ul>'
            '<p><b>الإجمالي: %s ج.م</b></p><p><a href="%s/" style="background:#111;color:#fff;padding:10px 18px;border-radius:12px;text-decoration:none">كمّل طلبك</a></p></div>'
            % (_html.escape(c.get('name') or 'عميلنا العزيز'), _html.escape(store),
               ''.join('<li>%s × %d — %s ج.م</li>' % (_html.escape(i['name']), i['qty'], money(i['price'] * i['qty'])) for i in c['items']),
               money(c['total']), PUBLIC_BASE()))
    em = (s.get('notify') or {}).get('email') or {}
    if not (em.get('enabled') and c.get('email')):
        raise ValueError('الإشعارات بالإيميل مش مفعّلة أو العميل مش عنده إيميل')
    send_email(em, c['email'], '%s — سلتك مستنياك' % store, text, html)
    log_notify('cart-reminder', True, c.get('email'))
    row = run('SELECT data FROM carts WHERE uid=?', (c['uid'],), 'one')
    if row:
        dd = json.loads(row[0]); dd['reminded'] = int(dd.get('reminded') or 0) + 1
        run('UPDATE carts SET data=? WHERE uid=?', (json.dumps(dd, ensure_ascii=False), c['uid']))
    return True


def PUBLIC_BASE():
    return (os.environ.get('PUBLIC_BASE_URL') or 'https://shop-eosin-tau.vercel.app').rstrip('/')


# ---------------- legal pages + SEO ----------------
def legal_text(key):
    s = settings_all()
    return (s.get('legal') or {}).get(key) or DEFAULT_LEGAL.get(key, '')


def md_to_html(text):
    """Tiny markdown: ## headings, - bullets, **bold**, blank-line paragraphs."""
    out, in_ul = [], False
    def inline(t):
        t = _html.escape(t)
        t = _re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', t)
        return t
    for raw in (text or '').split('\n'):
        line = raw.rstrip()
        if line.startswith('## '):
            if in_ul: out.append('</ul>'); in_ul = False
            out.append('<h2>%s</h2>' % inline(line[3:]))
        elif line.startswith('- '):
            if not in_ul: out.append('<ul>'); in_ul = True
            out.append('<li>%s</li>' % inline(line[2:]))
        elif not line.strip():
            if in_ul: out.append('</ul>'); in_ul = False
        else:
            if in_ul: out.append('</ul>'); in_ul = False
            out.append('<p>%s</p>' % inline(line))
    if in_ul: out.append('</ul>')
    return '\n'.join(out)


@app.get('/terms')
def page_terms():
    s = settings_all()
    return render_template('legal.html', boot=boot_json(), settings=settings_all(), base=PUBLIC_BASE(), title='الشروط والأحكام', slug='terms',
                           content=legal_text('terms'), content_html=md_to_html(legal_text('terms')), updated=(s.get('legal') or {}).get('updated', ''))


@app.get('/privacy')
def page_privacy():
    s = settings_all()
    return render_template('legal.html', boot=boot_json(), settings=settings_all(), base=PUBLIC_BASE(), title='سياسة الخصوصية', slug='privacy',
                           content=legal_text('privacy'), content_html=md_to_html(legal_text('privacy')), updated=(s.get('legal') or {}).get('updated', ''))


@app.get('/refund')
def page_refund():
    s = settings_all()
    return render_template('legal.html', boot=boot_json(), settings=settings_all(), base=PUBLIC_BASE(), title='سياسة الاسترجاع', slug='refund',
                           content=legal_text('refund'), content_html=md_to_html(legal_text('refund')), updated=(s.get('legal') or {}).get('updated', ''))



# ---------------- v6: Groq AI assistant + live support ----------------
GROQ_DEFAULT_MODELS = 'llama-3.3-70b-versatile,openai/gpt-oss-120b,meta-llama/llama-4-scout-17b-16e-instruct,llama-3.1-8b-instant'


def groq_models():
    return [m.strip() for m in (os.environ.get('GROQ_MODELS') or GROQ_DEFAULT_MODELS).split(',') if m.strip()]


def groq_chat(messages, max_tokens=500, temperature=0.3, budget=20):
    """Call Groq with automatic fallback across models. Returns text or None."""
    key = os.environ.get('GROQ_API_KEY') or ''
    if not key:
        return None
    start = time.time()
    for model in groq_models():
        left = budget - (time.time() - start)
        if left < 3:
            break
        try:
            body = json.dumps({'model': model, 'messages': messages, 'max_tokens': max_tokens, 'temperature': temperature}).encode()
            req = _urlreq.Request('https://api.groq.com/openai/v1/chat/completions', data=body, method='POST',
                                  headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json', 'User-Agent': 'shop/1.0'})
            with _urlreq.urlopen(req, timeout=min(10, left)) as r:
                d = json.loads(r.read().decode())
            txt = ((d.get('choices') or [{}])[0].get('message') or {}).get('content') or ''
            txt = _re.sub(r'<think>.*?</think>', '', txt, flags=_re.S).strip()
            if txt:
                return txt
        except Exception:
            continue
    return None


def product_facts(p):
    kind = {'digital': 'منتج رقمي (تسليم فوري بعد تأكيد الدفع)', 'service': 'خدمة (تنفيذ بعد تأكيد الدفع)'}.get(p.get('type'), 'منتج مادي (شحن)')
    parts = ['الاسم: %s' % p.get('name', ''), 'النوع: %s' % kind, 'السعر: %s ج.م' % p.get('price', '')]
    if p.get('oldPrice'):
        parts.append('السعر قبل الخصم: %s ج.م' % p.get('oldPrice'))
    if p.get('category'):
        parts.append('التصنيف: %s' % p.get('category'))
    if p.get('description'):
        parts.append('الوصف: %s' % p.get('description'))
    return '\n'.join(parts)


PAY_LABELS = {'vodafone': 'فودافون كاش', 'instapay': 'انستاباي', 'crypto': 'كريبتو USDT'}


def _real_value(v):
    """Return the configured value when it looks real, '' when it is a placeholder like 201000000000."""
    s = str(v or '').strip()
    if not s:
        return ''
    digits = ''.join(c for c in s if c.isdigit())
    if digits and len(digits) >= 8 and len(set(digits)) <= 3:
        return ''
    if len(set(s)) <= 2:
        return ''
    return s


def store_facts():
    """Facts the assistant is allowed to state about the store, built from live settings."""
    s = settings_all()
    f = ['اسم المتجر: %s' % (s.get('storeName') or 'المتجر')]
    pm = payment_methods()
    if pm:
        f.append('طرق الدفع المتاحة بس: %s. مفيش تحويل بنكي ولا فيزا ولا باي بال ولا أي طريقة تانية، فممنوع تذكرها. '
                 'الدفع تحويل، وبيانات التحويل بتظهر للعميل في صفحة الطلب بعد ما يعمل الطلب.'
                 % '، '.join(PAY_LABELS.get(k, k) for k in pm))
    else:
        f.append('الدفع متوقف مؤقتاً دلوقتي.')
    f.append('خطوات الشراء: يعمل حساب، يضيف المنتج للسلة، يكمل الطلب ويختار طريقة الدفع، يحوّل المبلغ، وبعدها يرفع إثبات الدفع (صورة أو نص أو الاتنين) من صفحة "مشترياتي".')
    f.append('بعد رفع الإثبات الإدارة بتراجع الطلب، ولما يتأكد الطلب بيتحول لمكتمل وبتظهر روابط التحميل في صفحة "مشترياتي".')
    ship = s.get('shipping') or {}
    if ship.get('enabled', True):
        try:
            flat = int(ship.get('flat') or 0)
        except Exception:
            flat = 0
        f.append('الشحن متاح لكل المحافظات، %s، ومدة التوصيل من 2 إلى 5 أيام عمل حسب المحافظة.'
                 % (('مصاريف الشحن %d ج.م' % flat) if flat else 'والشحن مجاني'))
    else:
        f.append('الشحن متوقف مؤقتاً دلوقتي.')
    f.append('التسليم: المنتجات الرقمية بتتسلم فوراً بعد تأكيد الدفع، الخدمات بتتنفذ بعد تأكيد الدفع، والمنتجات المادية بتتشحن وتوصل في 2 إلى 5 أيام عمل.')
    f.append('الاسترجاع: المنتجات الرقمية مش بترجع بعد التسليم إلا لو الملف تالف أو مش مطابق للوصف وساعتها بتتستبدل أو المبلغ بيترجع. الخدمات ممكن تتلغي قبل بدء التنفيذ. المنتجات المادية استبدال أو استرجاع خلال 14 يوم لو بحالتها الأصلية. رد المبلغ بيتم على نفس وسيلة الدفع خلال 5 إلى 10 أيام عمل.')
    f.append('صلاحية روابط التحميل 30 يوم، والروابط خاصة بالعميل وممنوع مشاركتها مع حد تاني.')
    c = s.get('contact') or {}
    chans = []
    if _real_value(c.get('whatsapp')):
        chans.append('واتساب المتجر')
    if _real_value(c.get('email')):
        chans.append('إيميل المتجر')
    chans.append('صفحة الدعم المباشر /support اللي بيرد فيها صاحب المتجر، والرد بيظهر للعميل في نفس الصفحة')
    f.append('التواصل مع الدعم: %s.' % '، و'.join(chans))
    return '\n'.join('- ' + x for x in f)


AI_SYS = ('أنت مساعد متجر "نوفا ستور" وبتتكلم عامية مصرية بسيطة وودودة ومحترمة. '
          'عندك "بيانات المتجر" و"بيانات المنتج" تحت، وكل إجابة لازم تكون منهم. '
          'قواعد لازم تلتزم بيها: '
          '1) ممنوع تخترع مواصفات أو أسعار أو خصومات أو ضمان أو مواعيد أو سياسات أو طرق دفع مش مكتوبة حرفياً في البيانات. '
          '2) أسئلة الدفع والشحن والتسليم والاسترجاع وخطوات الشراء والحساب إجابتها موجودة في بيانات المتجر، فجاوب عليها من غير ما تحوّل العميل للدعم. '
          '3) متضيفش أي كلام عن "الدعم المباشر" في الرد العادي. اذكر الدعم بس لو السؤال عن حالة طلب معيّن أو مشكلة في طلب أو شكوى أو حاجة مش موجودة في البيانات، وساعتها قول يضغط زرار "الدعم المباشر" أو يفتح صفحة /support. '
          '4) الرد من 2 لـ 4 جمل قصيرة، من غير عناوين ولا ماركداون ولا إيموجي.')


def ai_system(p=None):
    parts = [AI_SYS, '', 'بيانات المتجر:', store_facts()]
    if p:
        parts += ['', 'بيانات المنتج:', product_facts(p)]
        if p.get('aiExplain'):
            parts += ['', 'شرح سابق للمنتج:', p['aiExplain']]
    return '\n'.join(parts)


def local_explain(p):
    """Explanation built from the product record itself, used when the AI model is unavailable."""
    kind = {'digital': 'منتج رقمي بيتسلم فوراً بعد تأكيد الدفع',
            'service': 'خدمة بتتنفذ بعد تأكيد الدفع'}.get(p.get('type'), 'منتج مادي بيتشحن لكل المحافظات في 2 إلى 5 أيام عمل')
    bits = ['%s: %s.' % (p.get('name') or 'المنتج', kind)]
    try:
        bits.append('سعره %s ج.م.' % ('{:,.0f}'.format(float(p.get('price') or 0))))
    except Exception:
        pass
    d = (p.get('description') or '').strip()
    if d:
        bits.append(d[:260])
    bits.append('لو عندك سؤال تاني عن المنتج اسألني هنا.')
    return ' '.join(bits)


def local_answer(q, p=None):
    """Deterministic answer from store settings. Returns '' when the question needs a human."""
    s = settings_all()
    t = (q or '').strip()

    def has(*words):
        return any(w in t for w in words)

    ship = s.get('shipping') or {}
    try:
        flat = int(ship.get('flat') or 0)
    except Exception:
        flat = 0
    if has('شحن', 'توصيل', 'بتوصل', 'مصاريف', 'شيب'):
        if not ship.get('enabled', True):
            return 'الشحن متوقف مؤقتاً دلوقتي. تقدر تسأل عن أي منتج رقمي أو خدمة متاحة على الموقع.'
        return 'الشحن لكل المحافظات، %s، والتوصيل من 2 إلى 5 أيام عمل حسب المحافظة. تقدر تتابع حالة الطلب من صفحة "مشترياتي".' % (('مصاريفه %d ج.م' % flat) if flat else 'ومجاني')
    if has('دفع', 'فودافون', 'انستاباي', 'انستا باي', 'كريبتو', 'usdt', 'ادفع', 'أدفع'):
        pm = payment_methods()
        if not pm:
            return 'الدفع متوقف مؤقتاً دلوقتي، جرب بعد شوية.'
        return 'الدفع المتاح: %s. بعد ما تعمل الطلب بتظهرلك بيانات التحويل، وبعد التحويل ترفع إثبات الدفع (صورة أو نص أو الاتنين) من صفحة "مشترياتي" والإدارة بتراجعه.' % '، '.join(PAY_LABELS.get(k, k) for k in pm)
    if has('تسليم', 'بيتسلم', 'استلم', 'تحميل', 'الملف'):
        return 'المنتجات الرقمية بتتسلم فوراً بعد تأكيد الدفع، وروابط التحميل بتظهر في صفحة "مشترياتي" وصالحيتها 30 يوم. الخدمات بتتنفذ بعد تأكيد الدفع، والمادي بيشحن ويوصل في 2 إلى 5 أيام عمل.'
    if has('استرجاع', 'ارجاع', 'أرجّع', 'استبدال', 'مبلغ', 'فلوس'):
        return 'المنتجات الرقمية مش بترجع بعد التسليم إلا لو الملف تالف أو مش مطابق للوصف وساعتها بيتستبدل أو المبلغ بيترجع. الخدمات ممكن تلغيها قبل بدء التنفيذ، والمادي استرجاع خلال 14 يوم بحالته الأصلية. رد المبلغ على نفس وسيلة الدفع خلال 5 إلى 10 أيام عمل.'
    if has('حساب', 'تسجيل', 'اسجل', 'أسجل'):
        return 'الشراء بيحتاج حساب بسيط (اسم، إيميل، موبايل، باسورد) عشان تتابع طلبك وتلاقي روابط التحميل في أي وقت. التسجيل بياخد ثواني من صفحة "حسابي".'
    if has('طلب', 'اوردر', 'أوردر', 'حالة'):
        return 'تقدر تشوف حالة كل طلب من صفحة "مشترياتي" (قيد الدفع، قيد المراجعة، مكتمل). لو الطلب متأخر أو فيه مشكلة ابعت رقم الطلب في الدعم المباشر وهنراجعه.'
    return ''


def _needs_support(txt):
    return ('الدعم' in (txt or '')) or ('دعم مباشر' in (txt or ''))


def ai_explain(p):
    txt = groq_chat([
        {'role': 'system', 'content': ai_system(p)},
        {'role': 'user', 'content': 'اشرح المنتج للعميل في 3 إلى 5 جمل قصيرة: إيه هو، بيعمل إيه، وأهم تفاصيله. من غير عناوين ولا رموز زيادة.'}],
        max_tokens=350)
    return txt or local_explain(p)


def _src_hash(p):
    return _hl.sha1(('%s|%s|%s|%s|%s' % (p.get('name'), p.get('description'), p.get('price'), p.get('category'), p.get('type'))).encode()).hexdigest()[:12]


def ai_fill_explanations(products, limit=3):
    """Generate explanations for new/changed products. Mutates the list; returns True if changed."""
    changed = False
    n = 0
    for p in products:
        if not isinstance(p, dict) or not p.get('name'):
            continue
        h = _src_hash(p)
        if p.get('aiExplain') and p.get('aiSrc') == h:
            continue
        if n >= limit:
            break
        n += 1
        t = ai_explain(p)
        if t:
            p['aiExplain'] = t; p['aiSrc'] = h; changed = True
    return changed


@app.get('/api/ai/explain/<pid>')
def api_ai_explain(pid):
    products = kv_get('products') or []
    p = next((x for x in products if x.get('id') == pid), None)
    if not p:
        return jsonify(error='not found'), 404
    if p.get('aiExplain') and p.get('aiSrc') == _src_hash(p):
        return jsonify(text=p['aiExplain'])
    if limited('aiexp:' + ip(), 20, 3600):
        return jsonify(error='busy'), 429
    t = ai_explain(p)
    if not t:
        return jsonify(error='unavailable'), 503
    p['aiExplain'] = t; p['aiSrc'] = _src_hash(p)
    kv_set('products', products)
    return jsonify(text=t)


@app.post('/api/ai/chat')
def api_ai_chat():
    if limited('aichat:' + ip(), 120, 3600):
        return jsonify(error='كتير أوي دلوقتي، جرب بعد شوية أو افتح الدعم المباشر', support=True), 429
    d = request.get_json(silent=True) or {}
    products = kv_get('products') or []
    pid = clean(d.get('productId'), 80)
    p = None
    if pid:
        p = next((x for x in products if x.get('id') == pid), None)
        if not p:
            return jsonify(error='المنتج غير موجود'), 404
    hist = []
    for m in (d.get('messages') or [])[-8:]:
        if isinstance(m, dict) and m.get('role') in ('user', 'assistant'):
            c = clean(m.get('content'), 500)
            if c:
                hist.append({'role': m['role'], 'content': c})
    if not hist or hist[-1]['role'] != 'user':
        return jsonify(error='اكتب سؤالك'), 400
    q = hist[-1]['content']
    t = groq_chat([{'role': 'system', 'content': ai_system(p)}] + hist, max_tokens=400)
    if not t:
        t = local_answer(q, p)
    if not t:
        return jsonify(error='السؤال ده محتاج حد من الفريق. افتح الدعم المباشر وهنرد عليك في نفس الصفحة.', support=True), 503
    return jsonify(text=t, support=_needs_support(t))


def _support_init():
    run('CREATE TABLE IF NOT EXISTS support_msgs (id TEXT PRIMARY KEY, tid TEXT NOT NULL, data TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)')


def _support_rows(tid, after=0):
    _support_init()
    rows = run('SELECT id, data, created FROM support_msgs WHERE tid=? AND created>? ORDER BY created', (tid, after), 'all') or []
    out = []
    for r in rows:
        x = json.loads(r[1]); x['id'] = r[0]; x['ts'] = r[2]; out.append(x)
    return out


def _valid_tid(t):
    return bool(t) and len(t) == 24 and all(c in '0123456789abcdef' for c in t)


@app.post('/api/support')
def api_support_send():
    d = request.get_json(silent=True) or {}
    tid = clean(d.get('tid'), 24)
    if not _valid_tid(tid):
        return jsonify(error='bad thread'), 400
    if limited('support:' + ip(), 30, 3600):
        return jsonify(error='رسائل كتير، جرب بعد شوية'), 429
    text = clean(d.get('text'), 1000)
    if not text:
        return jsonify(error='اكتب رسالتك'), 400
    _support_init()
    prior = _support_rows(tid)
    name = clean(d.get('name'), 80) or 'زائر'
    contact = clean(d.get('contact'), 120)
    meta = {}
    if not prior:
        meta = {'name': name, 'contact': contact, 'page': clean(d.get('page'), 160)}
    run('INSERT INTO support_msgs (id, tid, data, created) VALUES (?,?,?,?)',
        (secrets.token_hex(6), tid, json.dumps(dict(meta, who='buyer', text=text), ensure_ascii=False), time.time()))
    first = (prior[0] if prior else meta)
    try:
        notify_owner('رسالة دعم مباشر جديدة', 'من: %s %s\n%s' % (first.get('name', name), first.get('contact', ''), text))
    except Exception:
        pass
    return jsonify(ok=True)


@app.get('/api/support/<tid>')
def api_support_poll(tid):
    if not _valid_tid(tid):
        return jsonify(messages=[])
    try:
        after = float(request.args.get('after') or 0)
    except Exception:
        after = 0
    return jsonify(messages=[{'who': m['who'], 'text': m['text'], 'ts': m['ts']} for m in _support_rows(tid, after)])


@app.post('/api/questions')
def api_question_create():
    if limited('question:' + ip(), 8, 3600):
        return jsonify(error='محاولات كثيرة، حاول لاحقاً'), 429
    d = request.get_json(silent=True) or {}
    pid = clean(d.get('productId'), 80)
    products = kv_get('products') or []
    p = next((x for x in products if x.get('id') == pid), None)
    if not p:
        return jsonify(error='المنتج غير موجود'), 404
    name = clean(d.get('name'), 80)
    contact = clean(d.get('contact'), 120)
    text = clean(d.get('text'), 800)
    if len(text) < 3:
        return jsonify(error='اكتب سؤالك'), 400
    if len(contact) < 5:
        return jsonify(error='اكتب رقم واتساب أو إيميل عشان نرد عليك'), 400
    qs = kv_get('questions') or []
    q = {'id': secrets.token_hex(5), 'pid': pid, 'productName': p.get('name', ''), 'name': name or 'زائر', 'contact': contact,
         'text': text, 'ts': time.time(), 'done': False}
    qs.insert(0, q)
    kv_set('questions', qs[:200])
    try:
        notify_owner('سؤال جديد عن منتج', 'المنتج: %s\nالاسم: %s\nللتواصل: %s\nالسؤال: %s' % (q['productName'], q['name'], contact, text))
    except Exception:
        pass
    return jsonify(ok=True)


@app.get('/p/<pid>')
def product_page(pid):
    products = kv_get('products') or []
    p = next((x for x in products if x.get('id') == pid), None)
    if not p:
        abort(404)
    summ, _ = reviews_summary()
    rel = [x for x in products if x.get('id') != pid and (x.get('category') == p.get('category'))][:3]
    if len(rel) < 3:
        rel += [x for x in products if x.get('id') != pid and x not in rel][:3 - len(rel)]
    return render_template('product.html', boot=boot_json(), settings=settings_all(), p=p, rating=summ.get(pid, {'avg': 0, 'count': 0}),
                           reviews=review_rows(pid)[:30], related=rel, base=PUBLIC_BASE())


@app.get('/support')
def support_page():
    return render_template('support.html', boot=boot_json(), settings=settings_all(), base=PUBLIC_BASE())


@app.get('/sitemap.xml')
def sitemap():
    root = PUBLIC_BASE()
    products = kv_get('products') or []
    urls = ['%s/' % root, '%s/support' % root, '%s/terms' % root, '%s/privacy' % root, '%s/refund' % root]
    urls += ['%s/p/%s' % (root, _urlparse.quote(p['id'])) for p in products if p.get('id')]
    body = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for u in urls:
        body.append('<url><loc>%s</loc><changefreq>daily</changefreq></url>' % _html.escape(u))
    body.append('</urlset>')
    return Response('\n'.join(body), content_type='application/xml')


@app.get('/img/<fid>')
def public_image(fid):
    f = get_file(fid)
    if not f or not str(f.get('mime', '')).startswith('image/'):
        abort(404)
    r = make_response(Response(f['raw'], content_type=f['mime']))
    r.headers['Cache-Control'] = 'public, max-age=2592000, immutable'
    return r


# ---------------- cron: abandoned cart reminders ----------------
@app.get('/api/cron/abandoned')
def cron_abandoned():
    key = request.args.get('key') or ''
    expected = os.environ.get('CRON_KEY') or ''
    if request.headers.get('x-vercel-cron') != '1' and (not expected or key != expected):
        abort(403)
    sent = 0
    for c in cart_rows():
        if c.get('reminded'):
            continue
        if time.time() - c['updated'] < 3 * 3600:
            continue
        try:
            send_cart_reminder(c)
            sent += 1
        except Exception:
            pass
    return jsonify(ok=True, sent=sent)



# ---------------- v5 admin: reviews, carts, notifications ----------------
if ADMIN_ENABLED:
    b5 = '/' + ADMIN_PATH

    @app.get(b5 + '/api/reviews')
    def a_reviews():
        e = need_admin()
        if e: return e
        catalog = {p['id']: p.get('name', '') for p in (kv_get('products') or [])}
        out = []
        for r in review_rows(only_approved=False):
            r['productName'] = catalog.get(r['pid'], '—')
            out.append(r)
        return jsonify(reviews=out)

    @app.put(b5 + '/api/reviews/<rid>')
    def a_review_put(rid):
        e = need_admin()
        if e: return e
        row = run('SELECT data FROM reviews WHERE id=?', (rid,), 'one')
        if not row: return jsonify(error='not found'), 404
        d = json.loads(row[0])
        body = request.get_json(silent=True) or {}
        if body.get('status') in ('approved', 'hidden'):
            d['status'] = body['status']
            run('UPDATE reviews SET data=? WHERE id=?', (json.dumps(d, ensure_ascii=False), rid))
        return jsonify(ok=True)

    @app.delete(b5 + '/api/reviews/<rid>')
    def a_review_del(rid):
        e = need_admin()
        if e: return e
        run('DELETE FROM reviews WHERE id=?', (rid,))
        return jsonify(ok=True)

    @app.get(b5 + '/api/delivery-mode')
    def a_dmode_get():
        e = need_admin()
        if e: return e
        return jsonify(mode=kv_get('deliveryMode') or 'auto')

    @app.put(b5 + '/api/delivery-mode')
    def a_dmode_put():
        e = need_admin()
        if e: return e
        m = (request.get_json(silent=True) or {}).get('mode')
        kv_set('deliveryMode', 'manual' if m == 'manual' else 'auto')
        return jsonify(ok=True)

    @app.post(b5 + '/api/orders/<oid>/deliver')
    def a_order_deliver(oid):
        e = need_admin()
        if e: return e
        o = get_order(oid)
        if not o: return jsonify(error='not found'), 404
        d = request.get_json(silent=True) or {}
        text = clean(d.get('text'), 2000)
        item = {'ts': time.time(), 'text': text}
        if d.get('file'):
            mime, raw = parse_data_url(d.get('file'), allow_any=True)
            if not raw:
                return jsonify(error='الملف غير مدعوم أو أكبر من 15 ميجا'), 400
            fname = clean(d.get('name'), 120) or 'file'
            item.update({'fileId': save_file('delivery-' + oid + '-' + fname, mime, raw, 'delivery'), 'name': fname, 'mime': mime})
        if not text and not item.get('fileId'):
            return jsonify(error='اكتب نص أو اختار ملف'), 400
        o.setdefault('deliveryItems', []).append(item)
        if d.get('markDelivered') and o.get('status') in ('paid', 'in_progress', 'shipped'):
            o['status'] = 'delivered'
            o.setdefault('history', []).append({'status': 'delivered', 'ts': time.time(), 'note': 'تسليم يدوي'})
        save_order(o)
        if o.get('userId'):
            add_notif(o['userId'], 'وصلك تسليم لطلبك %s' % oid, text[:200] or item.get('name', ''), oid)
        if o.get('email'):
            try:
                email_buyer(o['email'], 'تم تسليم طلبك %s' % oid, 'أهلاً %s،\nوصلك تسليم جديد لطلبك %s. افتح صفحة مشترياتك لعرضه:\n%s/my' % (o.get('customerName', ''), oid, PUBLIC_BASE()))
            except Exception:
                pass
        return jsonify(ok=True)

    @app.get(b5 + '/api/support')
    def a_support_threads():
        e = need_admin()
        if e: return e
        _support_init()
        rows = run('SELECT tid, data, created FROM support_msgs ORDER BY created', (), 'all') or []
        th = {}
        for r in rows:
            x = json.loads(r[1])
            t = th.setdefault(r[0], {'tid': r[0], 'name': '', 'contact': '', 'page': '', 'last': '', 'lastWho': '', 'ts': 0, 'count': 0})
            if x.get('name'): t['name'] = x['name']; t['contact'] = x.get('contact', ''); t['page'] = x.get('page', '')
            t['last'] = x.get('text', '')[:120]; t['lastWho'] = x.get('who'); t['ts'] = r[2]; t['count'] += 1
        return jsonify(threads=sorted(th.values(), key=lambda t: -t['ts']))

    @app.get(b5 + '/api/support/<tid>')
    def a_support_thread(tid):
        e = need_admin()
        if e: return e
        if not _valid_tid(tid): return jsonify(messages=[])
        return jsonify(messages=[{'who': m['who'], 'text': m['text'], 'ts': m['ts']} for m in _support_rows(tid)])

    @app.post(b5 + '/api/support/<tid>')
    def a_support_reply(tid):
        e = need_admin()
        if e: return e
        if not _valid_tid(tid): return jsonify(error='bad'), 400
        text = clean((request.get_json(silent=True) or {}).get('text'), 1000)
        if not text: return jsonify(error='empty'), 400
        _support_init()
        run('INSERT INTO support_msgs (id, tid, data, created) VALUES (?,?,?,?)',
            (secrets.token_hex(6), tid, json.dumps({'who': 'owner', 'text': text}, ensure_ascii=False), time.time()))
        return jsonify(ok=True)

    @app.post(b5 + '/api/ai/regenerate')
    def a_ai_regen():
        e = need_admin()
        if e: return e
        products = kv_get('products') or []
        for p in products:
            p.pop('aiExplain', None)
        ch = ai_fill_explanations(products, limit=4)
        kv_set('products', products)
        return jsonify(ok=True, changed=ch)

    @app.get(b5 + '/api/questions')
    def a_questions():
        e = need_admin()
        if e: return e
        return jsonify(questions=kv_get('questions') or [])

    @app.put(b5 + '/api/questions/<qid>')
    def a_question_put(qid):
        e = need_admin()
        if e: return e
        qs = kv_get('questions') or []
        for q in qs:
            if q.get('id') == qid:
                q['done'] = bool((request.get_json(silent=True) or {}).get('done'))
        kv_set('questions', qs)
        return jsonify(ok=True)

    @app.delete(b5 + '/api/questions/<qid>')
    def a_question_del(qid):
        e = need_admin()
        if e: return e
        kv_set('questions', [q for q in (kv_get('questions') or []) if q.get('id') != qid])
        return jsonify(ok=True)

    @app.get(b5 + '/api/carts')
    def a_carts():
        e = need_admin()
        if e: return e
        return jsonify(carts=cart_rows())

    @app.post(b5 + '/api/carts/<uid>/remind')
    def a_cart_remind(uid):
        e = need_admin()
        if e: return e
        c = next((x for x in cart_rows() if x['uid'] == uid), None)
        if not c: return jsonify(error='السلة فاضية أو اتحولت لطلب'), 404
        try:
            send_cart_reminder(c)
        except Exception as ex:
            return jsonify(error='تعذر إرسال التذكير: %s' % ex), 400
        return jsonify(ok=True)

    @app.delete(b5 + '/api/carts/<uid>')
    def a_cart_del(uid):
        e = need_admin()
        if e: return e
        run('DELETE FROM carts WHERE uid=?', (uid,))
        return jsonify(ok=True)

    @app.post(b5 + '/api/notify/test')
    def a_notify_test():
        e = need_admin()
        if e: return e
        s = settings_all()
        results = {}
        n = s.get('notify') or {}
        for ch in ('email', 'whatsapp', 'telegram'):
            cfg = n.get(ch) or {}
            if not cfg.get('enabled'):
                results[ch] = 'متوقف'
                continue
            try:
                if ch == 'email':
                    send_email(cfg, cfg.get('to') or cfg.get('user'), '%s — إشعار تجريبي' % (s.get('storeName') or 'المتجر'),
                               'ده إشعار تجريبي من متجرك. لو وصلك، الإشعارات شغالة تمام.')
                elif ch == 'whatsapp':
                    _wa_send(cfg, 'إشعار تجريبي من متجرك ✅')
                else:
                    _tg_send(cfg, 'إشعار تجريبي من متجرك ✅')
                results[ch] = 'تم الإرسال'
                log_notify(ch, True, 'test')
            except Exception as ex:
                results[ch] = 'فشل: %s' % ex
                log_notify(ch, False, 'test', ex)
        return jsonify(ok=True, results=results)

    @app.get(b5 + '/api/notify/log')
    def a_notify_log():
        e = need_admin()
        if e: return e
        return jsonify(log=kv_get('notify_log') or [])


if __name__ == '__main__':
    app.run(port=int(os.environ.get('PORT', 8000)))
