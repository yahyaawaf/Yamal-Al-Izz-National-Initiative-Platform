import os, json, sqlite3, secrets, hashlib, hmac, time, re, base64, io, csv, mimetypes, threading
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server, WSGIServer
from socketserver import ThreadingMixIn
from PIL import Image, ImageOps
ROOT=Path(__file__).resolve().parent; PUBLIC=ROOT/'public'
DATA=Path(os.getenv('DATA_DIR',str(ROOT/'data'))); DATA.mkdir(parents=True,exist_ok=True)
DATABASE_URL=os.getenv('DATABASE_URL','').strip()
if os.getenv('RENDER') and not DATABASE_URL: raise RuntimeError('DATABASE_URL must be configured on Render')
DB=DATA/'initiative.sqlite3'; PASSWORD=os.getenv('ADMIN_PASSWORD',''); SECURE=os.getenv('COOKIE_SECURE','0')=='1'
ORIGIN=(os.getenv('PUBLIC_ORIGIN') or os.getenv('RENDER_EXTERNAL_URL') or '').rstrip('/')
ROLES=['طلاب وطالبات','أولياء الأمور','معلمات ومعلمون','إداريات وإداريون','مشرفون تربويون','منسوبو إدارة التعليم','أفراد المجتمع']
KINDS=['رسالة','رسمة','تصميم','قصيدة','صورة']
ANSWERS=[1,0,2,1,0]
LIMIT=threading.Lock(); HITS={}
Image.MAX_IMAGE_PIXELS=12_000_000

class PgConnection:
 def __init__(self,c): self.c=c
 def execute(self,query,args=()): return self.c.execute(query.replace('?', '%s'),args)
 def executescript(self,script):
  for statement in script.split(';'):
   if statement.strip(): self.c.execute(statement)

@contextmanager
def conn():
 if DATABASE_URL:
  import psycopg
  from psycopg.rows import dict_row
  with psycopg.connect(DATABASE_URL,connect_timeout=15,row_factory=dict_row) as c:
   yield PgConnection(c)
 else:
  c=sqlite3.connect(DB,timeout=10);c.row_factory=sqlite3.Row
  try:
   with c: yield c
  finally:c.close()
with conn() as c:
 c.executescript('''PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS entries(id TEXT PRIMARY KEY, alias TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, picture BLOB, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
 CREATE TABLE IF NOT EXISTS quizzes(id TEXT PRIMARY KEY, alias TEXT NOT NULL, role TEXT NOT NULL, score INTEGER NOT NULL, created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
 CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, expires INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS entry_status ON entries(status,created);''' if not DATABASE_URL else '''
 CREATE TABLE IF NOT EXISTS entries(id TEXT PRIMARY KEY, alias TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, picture BYTEA, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), created TEXT NOT NULL DEFAULT (to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')));
 CREATE TABLE IF NOT EXISTS quizzes(id TEXT PRIMARY KEY, alias TEXT NOT NULL, role TEXT NOT NULL, score INTEGER NOT NULL, created TEXT NOT NULL DEFAULT (to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')));
 CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, expires BIGINT NOT NULL);
 CREATE INDEX IF NOT EXISTS entry_status ON entries(status,created);''')

def response(start,status,body,typ='application/json; charset=utf-8',headers=()):
 if not isinstance(body,bytes): body=json.dumps(body,ensure_ascii=False).encode()
 start(status,[('Content-Type',typ),('Content-Length',str(len(body))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('X-Frame-Options','DENY'),('Permissions-Policy','camera=(), microphone=(), geolocation=()'),('Content-Security-Policy',"default-src 'self'; img-src 'self' data: https://yamal-alizz-baish4.gildedchest2.chatgpt.site; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),*headers]); return [body]

def read_json(e):
 n=int(e.get('CONTENT_LENGTH') or 0)
 if not 0<n<=8_000_000: raise ValueError('حجم الطلب غير مسموح')
 d=json.loads(e['wsgi.input'].read(n));
 if not isinstance(d,dict): raise ValueError('طلب غير صالح')
 return d

def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def token(e):
 try: c=SimpleCookie(e.get('HTTP_COOKIE','')); return c['admin'].value if 'admin' in c else ''
 except: return ''
def admin(e):
 t=token(e)
 if not t:return False
 with conn() as c:return bool(c.execute('SELECT 1 FROM sessions WHERE token=? AND expires>?',(digest(t),int(time.time()))).fetchone())
def cookie(t,age):return ('Set-Cookie',f'admin={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if SECURE else ''))
def permitted(e):
 expected=ORIGIN or (e.get('wsgi.url_scheme','http')+'://'+e.get('HTTP_HOST',''))
 return e.get('HTTP_ORIGIN')==expected

def rate(e,group,maxn,window):
 key=(e.get('REMOTE_ADDR',''),group); now=time.monotonic()
 with LIMIT:
  if len(HITS)>10000:
   for k,v in list(HITS.items()):
    if now-v[0]>600: HITS.pop(k,None)
  t,n=HITS.get(key,(now,0)); t,n=(now,0) if now-t>window else (t,n)
  HITS[key]=(t,n+1); return n<maxn

def clean(d,k,maxlen,required=True):
 v=d.get(k,'')
 if not isinstance(v,str):raise ValueError('قيمة غير صالحة')
 v=v.strip()
 if (required and not v) or len(v)>maxlen:raise ValueError('يرجى مراجعة طول الحقول المطلوبة')
 if re.search(r'https?://|www\.|[\w.+-]+@[\w.-]+\.[\w.-]+|(?:[\d٠-٩۰-۹][\s\-]*){7,}',v,re.I):raise ValueError('يرجى حذف أرقام التواصل والروابط والبيانات الشخصية')
 return v

def identity(d):
 a=clean(d,'alias',30); r=d.get('role');
 if r not in ROLES or d.get('consent') is not True:raise ValueError('اختر الفئة وأكد الموافقة')
 return a,r

def picture(s):
 if not s:return None
 if not isinstance(s,str) or not re.match(r'^data:image/(png|jpeg|webp);base64,',s):raise ValueError('صيغة الصورة غير مدعومة')
 try:
  raw=base64.b64decode(s.split(',',1)[1],validate=True)
  if len(raw)>5_000_000:raise ValueError()
  with Image.open(io.BytesIO(raw)) as im:
   if im.format not in ('JPEG','PNG','WEBP') or im.width*im.height>12_000_000:raise ValueError()
   im=ImageOps.exif_transpose(im).convert('RGB'); im.thumbnail((1600,1600)); out=io.BytesIO(); im.save(out,'JPEG',quality=85); return out.getvalue()
 except Exception:raise ValueError('تعذرت قراءة الصورة أو تجاوزت الحد المسموح')

def rows(c,where='1=1',args=(),limit=''):
 return [dict(r) for r in c.execute('SELECT id,alias,role,kind,title,body,created,status,picture IS NOT NULL AS has_image FROM entries WHERE '+where+' ORDER BY created DESC '+limit,args)]
def stats(c,private=False):
 wh='' if private else " WHERE status='approved'"
 cats=[dict(r) for r in c.execute('SELECT role, count(*) AS count FROM entries'+wh+' GROUP BY role')]
 out={'published':c.execute("SELECT count(*) AS total FROM entries WHERE status='approved'").fetchone()['total'],'messages':c.execute("SELECT count(*) AS total FROM entries WHERE status='approved' AND kind='رسالة'").fetchone()['total'],'art':c.execute("SELECT count(*) AS total FROM entries WHERE status='approved' AND kind!='رسالة'").fetchone()['total'],'roles':cats}
 if private:out.update({r['status']:r['n'] for r in c.execute('SELECT status,count(*) n FROM entries GROUP BY status')});out['quizzes']=c.execute('SELECT count(*) AS total FROM quizzes').fetchone()['total']
 return out

def app(e,start):
 p=e['PATH_INFO']; m=e['REQUEST_METHOD']; q=parse_qs(e.get('QUERY_STRING','')); reply=lambda o,s='200 OK':response(start,s,o)
 try:
  if p.startswith('/api/'):
   if m in ('POST','DELETE','PATCH') and not permitted(e):return reply({'error':'مصدر الطلب غير مسموح'},'403 Forbidden')
   if p=='/api/public' and m=='GET':
    offset=max(0,min(int(q.get('offset',['0'])[0]),1000000))
    with conn() as c:return reply({'entries':rows(c,"status='approved'",(),f'LIMIT 100 OFFSET {offset}'),'stats':stats(c)})
   if p=='/api/entry' and m=='POST':
    if not rate(e,'submit',8,600):return reply({'error':'تجاوزت الحد المؤقت للمشاركات'},'429 Too Many Requests')
    d=read_json(e); a,r=identity(d); k=d.get('kind');
    if k not in KINDS:raise ValueError('نوع المشاركة غير صالح')
    title=clean(d,'title',80,k!='رسالة'); body=clean(d,'body',600,k in ('رسالة','قصيدة')); img=picture(d.get('image'))
    if k in ('رسمة','تصميم','صورة') and not img:raise ValueError('أرفق صورة')
    if k=='رسالة' and img:raise ValueError('الرسالة نصية فقط')
    i=secrets.token_hex(12)
    with conn() as c:c.execute('INSERT INTO entries(id,alias,role,kind,title,body,picture) VALUES(?,?,?,?,?,?,?)',(i,a,r,k,title,body,img))
    return reply({'id':i,'status':'pending'},'201 Created')
   if p=='/api/track' and m=='GET':
    if not rate(e,'track',60,60):return reply({'error':'حاول لاحقًا'},'429 Too Many Requests')
    with conn() as c:r=c.execute('SELECT status,created FROM entries WHERE id=?',(q.get('code',[''])[0],)).fetchone()
    return reply(dict(r) if r else {'error':'لم نجد هذا الرمز'},'200 OK' if r else '404 Not Found')
   if p=='/api/quiz' and m=='POST':
    if not rate(e,'quiz',12,600):return reply({'error':'حاول لاحقًا'},'429 Too Many Requests')
    d=read_json(e); a,r=identity(d); ans=d.get('answers');
    if not isinstance(ans,list) or len(ans)!=5 or any(type(x)!=int or x not in range(3) for x in ans):raise ValueError('أجب عن جميع الأسئلة')
    score=sum(x==y for x,y in zip(ans,ANSWERS)); i=secrets.token_hex(12)
    with conn() as c:c.execute('INSERT INTO quizzes(id,alias,role,score) VALUES(?,?,?,?)',(i,a,r,score))
    return reply({'score':score,'id':i},'201 Created')
   if p=='/api/login' and m=='POST':
    if not PASSWORD or len(PASSWORD)<12:return reply({'error':'لم يتم إعداد كلمة مرور الإدارة بعد'},'503 Service Unavailable')
    if not rate(e,'login',5,300):return reply({'error':'محاولات كثيرة، حاول لاحقًا'},'429 Too Many Requests')
    d=read_json(e); pw=d.get('password','');
    if not isinstance(pw,str) or not hmac.compare_digest(pw.encode(),PASSWORD.encode()):return reply({'error':'كلمة المرور غير صحيحة'},'401 Unauthorized')
    t=secrets.token_urlsafe(32)
    with conn() as c:c.execute('DELETE FROM sessions WHERE expires<=?',(int(time.time()),));c.execute('INSERT INTO sessions VALUES(?,?)',(digest(t),int(time.time())+28800))
    return response(start,'200 OK',{'ok':True},headers=[cookie(t,28800)])
   if p=='/api/logout' and m=='POST':
    with conn() as c:c.execute('DELETE FROM sessions WHERE token=?',(digest(token(e)),))
    return response(start,'200 OK',{'ok':True},headers=[cookie('',0)])
   if p.startswith('/api/image/') and m=='GET':
    with conn() as c:r=c.execute('SELECT picture,status FROM entries WHERE id=?',(p.split('/')[-1],)).fetchone()
    if r and r['picture'] and (r['status']=='approved' or admin(e)):return response(start,'200 OK',r['picture'],'image/jpeg')
    return reply({'error':'غير متاح'},'404 Not Found')
   if p.startswith('/api/admin'):
    if not admin(e):return reply({'error':'يلزم تسجيل الدخول'},'401 Unauthorized')
    if p=='/api/admin' and m=='GET':
     offset=max(0,min(int(q.get('offset',['0'])[0]),1000000)); st=q.get('status',['all'])[0]; w='status=?' if st in ('pending','approved','rejected') else '1=1'
     with conn() as c:return reply({'entries':rows(c,w,(st,) if w!='1=1' else (),f'LIMIT 100 OFFSET {offset}'),'stats':stats(c,True)})
    if p=='/api/admin/moderate' and m=='POST':
     d=read_json(e); st=d.get('status'); i=d.get('id');
     if st not in ('approved','rejected','pending','delete') or not isinstance(i,str):raise ValueError('إجراء غير صالح')
     with conn() as c:
      result=c.execute('DELETE FROM entries WHERE id=?',(i,)) if st=='delete' else c.execute('UPDATE entries SET status=? WHERE id=?',(st,i))
      if not result.rowcount:return reply({'error':'المشاركة غير موجودة'},'404 Not Found')
     return reply({'ok':True})
    if p=='/api/admin/export' and m=='GET':
     b=io.StringIO(); w=csv.writer(b); typ=q.get('type',['entries'])[0]
     safe=lambda s: "'"+str(s) if str(s).lstrip().startswith(('=','+','-','@')) else s
     with conn() as c:
      if typ=='quiz':
       w.writerow(['الرمز','الاسم المستعار','الفئة','النتيجة من 5','التاريخ']); rs=c.execute('SELECT id,alias,role,score,created FROM quizzes ORDER BY created DESC')
      else:
       w.writerow(['الرمز','الاسم المستعار','الفئة','النوع','العنوان','النص','الحالة','التاريخ']);rs=c.execute('SELECT id,alias,role,kind,title,body,status,created FROM entries ORDER BY created DESC')
      for r in rs:w.writerow([safe(v) for v in (r.values() if isinstance(r,dict) else r)])
     return response(start,'200 OK',('\ufeff'+b.getvalue()).encode(),'text/csv; charset=utf-8',[('Content-Disposition',f'attachment; filename="{typ if typ=="quiz" else "entries"}.csv"')])
   return reply({'error':'المسار غير موجود'},'404 Not Found')
  if m!='GET':return reply({'error':'طريقة غير مسموحة'},'405 Method Not Allowed')
  f=(PUBLIC/('index.html' if p=='/' else p.lstrip('/'))).resolve()
  if PUBLIC not in f.parents or not f.is_file():return reply({'error':'غير موجود'},'404 Not Found')
  return response(start,'200 OK',f.read_bytes(),mimetypes.guess_type(f)[0] or 'application/octet-stream')
 except (ValueError,TypeError,KeyError,OverflowError):return reply({'error':'يرجى التحقق من البيانات المدخلة أو حجم الملف'},'400 Bad Request')
 except Exception as exc:
  print(type(exc).__name__,flush=True);return reply({'error':'تعذر إتمام الطلب، حاول مرة أخرى'},'500 Internal Server Error')

class Threaded(ThreadingMixIn,WSGIServer):daemon_threads=True
if __name__=='__main__':
 port=int(os.getenv('PORT','8000'));print(f'http://localhost:{port}',flush=True);make_server(os.getenv('HOST','127.0.0.1'),port,app,server_class=Threaded).serve_forever()
