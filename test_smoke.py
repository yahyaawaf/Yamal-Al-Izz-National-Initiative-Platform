import os,tempfile,threading,unittest,io,base64
os.environ['DATA_DIR']=tempfile.mkdtemp(prefix='yamal-test-');os.environ['ADMIN_PASSWORD']='Test-Only-123456'
import server
from wsgiref.util import setup_testing_defaults
import json
from PIL import Image

def req(path,method='GET',body=None,cookie=None,origin='http://localhost:8765'):
 env={};setup_testing_defaults(env);env.update(PATH_INFO=path.split('?')[0],QUERY_STRING=path.partition('?')[2],REQUEST_METHOD=method,HTTP_HOST='localhost:8765',HTTP_ORIGIN=origin,REMOTE_ADDR='test');data=json.dumps(body).encode() if body is not None else b'';env['CONTENT_LENGTH']=str(len(data));env['wsgi.input']=io.BytesIO(data)
 if cookie:env['HTTP_COOKIE']=cookie
 out={}
 def start(s,h):out['status']=int(s.split()[0]);out['headers']=dict(h)
 raw=b''.join(server.app(env,start));out['body']=json.loads(raw) if out['headers']['Content-Type'].startswith('application/json') else raw;return out

def check():
 d={'alias':'محب الوطن','role':server.ROLES[0],'kind':'رسالة','title':'','body':'شكرًا لحماة الوطن','consent':True}
 assert req('/api/public')['body']['stats']['published']==0
 assert req('/api/admin')['status']==401
 assert req('/api/entry','POST',d,origin='http://evil.test')['status']==403
 r=req('/api/entry','POST',d);assert r['status']==201,r;code=r['body']['id']
 assert req('/api/public')['body']['entries']==[]
 assert req('/api/track?code='+code)['body']['status']=='pending'
 assert req('/api/login','POST',{'password':'wrong'})['status']==401
 r=req('/api/login','POST',{'password':'Test-Only-123456'});assert r['status']==200,r;c=r['headers']['Set-Cookie'].split(';')[0]
 assert req('/api/admin',cookie=c)['body']['stats']['pending']==1
 assert req('/api/admin/moderate','POST',{'id':code,'status':'approved'},c)['status']==200
 assert req('/api/public')['body']['entries'][0]['body']==d['body']
 assert req('/api/track?code='+code)['body']['status']=='approved'
 b=io.BytesIO();Image.new('RGB',(50,50),'green').save(b,'PNG');d.update(kind='رسمة',title='رسم وطني',image='data:image/png;base64,'+base64.b64encode(b.getvalue()).decode());r=req('/api/entry','POST',d);assert r['status']==201,r;im=r['body']['id'];assert req('/api/image/'+im)['status']==404;assert req('/api/image/'+im,cookie=c)['status']==200
 assert req('/api/admin/moderate','POST',{'id':im,'status':'approved'},c)['status']==200;assert req('/api/image/'+im)['status']==200
 assert req('/api/quiz','POST',{'alias':'محب الوطن','role':server.ROLES[0],'consent':True,'answers':[1,0,2,1,0]})['body']['score']==5
 assert req('/api/admin/export',cookie=c)['status']==200
 assert req('/api/admin/export?type=quiz',cookie=c)['status']==200
 assert req('/api/admin/moderate','POST',{'id':code,'status':'rejected'},c)['status']==200
 assert req('/api/public')['body']['stats']['messages']==0
 assert req('/api/admin/moderate','POST',{'id':im,'status':'delete'},c)['status']==200
 assert req('/api/logout','POST',{},c)['status']==200;assert req('/api/admin',cookie=c)['status']==401
 print('PASS: moderation, persistent SQLite, tracking, protected images, quiz, export, CSRF, session and deletion.')
if __name__=='__main__':check()
