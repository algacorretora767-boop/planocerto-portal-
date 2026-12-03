import os, sqlite3, secrets, hmac, hashlib, time, json, re, threading, unicodedata
from datetime import date
from pathlib import Path
from flask import Flask, request, session, jsonify, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

ROOT=Path(__file__).resolve().parent
app=Flask(__name__)
app.secret_key=os.environ.get('SECRET_KEY') or 'LOCAL-ONLY-CHANGE-ME-BEFORE-PUBLISHING-9f3d7b2a'
DB=os.environ.get('DATABASE_PATH',str(ROOT/'portal.sqlite3'))
app.config.update(SESSION_COOKIE_SECURE=os.environ.get('LOCAL_TEST')!='1',SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',PERMANENT_SESSION_LIFETIME=1800,MAX_CONTENT_LENGTH=16384)
STEPS=['Em análise','Aguardando vigência','Ativo','Com pendências','Cancelado']
LOCK=threading.Lock()

def db():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; return c

with db() as c:
    c.executescript('''
    CREATE TABLE IF NOT EXISTS records(cpf TEXT PRIMARY KEY,nome TEXT,nascimento TEXT,telefone TEXT,plano TEXT,vigencia TEXT,status TEXT,history TEXT);
    CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,n INTEGER,expires INTEGER);
    CREATE TABLE IF NOT EXISTS admin_credentials(id INTEGER PRIMARY KEY CHECK(id=1),password_hash TEXT NOT NULL,must_change INTEGER NOT NULL,version INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,cpf TEXT,at TEXT,changes TEXT,reason TEXT);
    CREATE TABLE IF NOT EXISTS client_versions(cpf TEXT PRIMARY KEY,version INTEGER NOT NULL);
    ''')
    cols={r['name'] for r in c.execute('PRAGMA table_info(records)')}
    if 'access_hash' not in cols: c.execute('ALTER TABLE records ADD COLUMN access_hash TEXT')
    c.execute('CREATE INDEX IF NOT EXISTS idx_records_name ON records(nome)')
    c.execute('INSERT OR IGNORE INTO admin_credentials VALUES(1,?,1,1)',(generate_password_hash('123456'),))

def credentials():
    with db() as c: return c.execute('SELECT * FROM admin_credentials WHERE id=1').fetchone()

def err(message,code=400): return jsonify(error=message),code

def allowed(key,limit,seconds):
    with LOCK,db() as c:
        c.execute('BEGIN IMMEDIATE'); now=int(time.time()); c.execute('DELETE FROM limits WHERE expires<=?',(now,))
        row=c.execute('SELECT n FROM limits WHERE k=?',(key,)).fetchone()
        if row and row['n']>=limit: return False
        if row: c.execute('UPDATE limits SET n=n+1 WHERE k=?',(key,))
        else: c.execute('INSERT INTO limits VALUES(?,?,?)',(key,1,now+seconds))
        return True

def code_hash(record_id,code):
    return hmac.new(app.secret_key.encode(),(record_id+':'+code).encode(),hashlib.sha256).hexdigest()

def public_record(record_id):
    with db() as c: r=c.execute('SELECT nome,plano,vigencia,status,history FROM records WHERE cpf=?',(record_id,)).fetchone()
    if not r: return None
    return {k:r[k] for k in ('nome','plano','vigencia','status')}

def login(role,record_id=None):
    session.clear(); session.update(role=role,record_id=record_id,csrf=secrets.token_hex(24),expires=time.time()+1800); session.permanent=True

@app.before_request
def guard():
    role=session.get('role')
    if role in ('admin','admin_setup'):
        cred=credentials()
        if not cred or session.get('version')!=cred['version']: session.clear()
    if session.get('expires',0)<time.time() and role: session.clear()
    if request.method=='POST' and (not session.get('csrf') or not hmac.compare_digest(request.headers.get('X-CSRF',''),session['csrf'])):
        return err('Sessão inválida. Atualize a página e tente novamente.',403)

@app.after_request
def headers(response):
    response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
    return response

@app.get('/')
def index(): return send_from_directory(ROOT,'index.html')
@app.get('/admin')
def admin_page(): return send_from_directory(ROOT,'admin.html')

@app.get('/api/session')
def state():
    session.setdefault('csrf',secrets.token_hex(24))
    role=session.get('role')
    return jsonify(csrf=session['csrf'],role=role,record=public_record(session['record_id']) if role=='client' else None)

@app.post('/api/admin-login')
def admin_login():
    ip=str(request.remote_addr or 'unknown')
    if not allowed('admin:'+ip,5,900): return err('Muitas tentativas. Aguarde 15 minutos.',429)
    cred=credentials(); password=str((request.get_json() or {}).get('password',''))
    if not check_password_hash(cred['password_hash'],password): return err('Senha incorreta.',401)
    login('admin_setup' if cred['must_change'] else 'admin'); session['version']=cred['version']
    return jsonify(csrf=session['csrf'],must_change=bool(cred['must_change']))

@app.post('/api/change-password')
def change_password():
    if session.get('role') not in ('admin','admin_setup'): return err('Acesso restrito.',403)
    password=(request.get_json() or {}).get('password','')
    if not isinstance(password,str) or not 12<=len(password)<=128: return err('A senha deve ter de 12 a 128 caracteres.')
    with db() as c:
        cur=c.execute('UPDATE admin_credentials SET password_hash=?,must_change=0,version=version+1 WHERE id=1 AND version=?',(generate_password_hash(password),session['version']))
        if cur.rowcount!=1: return err('Sessão inválida. Entre novamente.',403)
    login('admin'); session['version']=credentials()['version']
    return jsonify(csrf=session['csrf'])

@app.post('/api/client-lookup')
def client_lookup():
    d=request.get_json() or {}; name=' '.join(str(d.get('name','')).strip().split()); code=str(d.get('code','')).strip().upper()
    ip=str(request.remote_addr or 'unknown')
    if not allowed('lookup:'+ip,12,900): return err('Muitas consultas. Aguarde alguns minutos.',429)
    if not name or len(name)>150 or not re.fullmatch(r'[A-Z0-9]{8}',code,re.I): return err('Nome ou código não conferem.',401)
    with db() as c: rows=c.execute('SELECT cpf,access_hash FROM records WHERE lower(trim(nome))=lower(?)',(name,)).fetchall()
    match=None
    for row in rows:
        expected=code_hash(row['cpf'],code)
        stored=row['access_hash'] or ('0'*64)
        if hmac.compare_digest(expected,stored): match=row['cpf']
    if not match: return err('Nome ou código não conferem. Confira os dados com seu corretor.',401)
    login('client',match)
    return jsonify(csrf=session['csrf'],record=public_record(match))

@app.post('/api/logout')
def logout(): session.clear(); return jsonify(ok=True)

@app.get('/api/records')
def records():
    if session.get('role')!='admin': return err('Acesso restrito.',403)
    with db() as c: rows=c.execute('SELECT cpf,nome,plano,vigencia,status,access_hash FROM records ORDER BY nome').fetchall()
    return jsonify(records=[{'id':r['cpf'],'nome':r['nome'],'plano':r['plano'],'vigencia':r['vigencia'],'status':r['status'],'has_code':bool(r['access_hash'])} for r in rows])

@app.post('/api/save')
def save():
    if session.get('role')!='admin': return err('Acesso restrito.',403)
    d=request.get_json() or {}; record_id=d.get('id') or secrets.token_urlsafe(12)
    name=' '.join(str(d.get('nome','')).strip().split()); plan=str(d.get('plano','')).strip(); vig=str(d.get('vigencia','')).strip(); status=d.get('status')
    if not name or len(name)>150 or not plan or len(plan)>150 or status not in STEPS: return err('Preencha nome, plano e status corretamente.')
    try:
        if vig: date.fromisoformat(vig)
    except ValueError: return err('Informe uma data de vigência válida.')
    code=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(8))
    digest=code_hash(record_id,code)
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); old=c.execute('SELECT * FROM records WHERE cpf=?',(record_id,)).fetchone()
        if d.get('id') and not old: return err('Cadastro não encontrado.',404)
        oldvals={k:(old[k] if old else '') for k in ('nome','plano','vigencia','status')}
        newvals={'nome':name,'plano':plan,'vigencia':vig,'status':status}
        changes={k:{'antes':oldvals[k] or None,'depois':v or None} for k,v in newvals.items() if oldvals[k]!=v}
        history=json.loads(old['history']) if old and old['history'] else []
        if not history or history[-1]!=status: history.append(status)
        c.execute('''INSERT INTO records(cpf,nome,nascimento,telefone,plano,vigencia,status,history,access_hash)
                     VALUES(?,?, '', '',?,?,?, ?,?)
                     ON CONFLICT(cpf) DO UPDATE SET nome=excluded.nome,plano=excluded.plano,vigencia=excluded.vigencia,status=excluded.status,history=excluded.history,access_hash=excluded.access_hash''',
                  (record_id,name,plan,vig,status,json.dumps(history,ensure_ascii=False),digest))
        if changes: c.execute("INSERT INTO audit(cpf,at,changes,reason) VALUES(?,datetime('now'),?,?)",(record_id,json.dumps(changes,ensure_ascii=False),'Atualização pelo painel'))
    return jsonify(ok=True,id=record_id,access_code=code)

@app.get('/api/audit/<record_id>')
def audit(record_id):
    if session.get('role')!='admin': return err('Acesso restrito.',403)
    with db() as c: rows=[dict(r) for r in c.execute('SELECT at,changes,reason FROM audit WHERE cpf=? ORDER BY id DESC',(record_id,))]
    for row in rows: row['changes']=json.loads(row['changes'])
    return jsonify(history=rows)

if __name__=='__main__':
    app.run(host='127.0.0.1',port=8000,debug=False)
