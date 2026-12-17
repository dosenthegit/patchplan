# Optional isolated browser check. Requires Python Playwright, Chromium and OpenSSL.
import os,ssl,tempfile,subprocess,http.server,threading,http.client,time,json,secrets
from pathlib import Path
from playwright.sync_api import sync_playwright
base='https://127.0.0.1:18443'
with tempfile.TemporaryDirectory() as d:
 d=Path(d);cert=d/'tls.crt';key=d/'tls.key'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-keyout',str(key),'-out',str(cert),'-days','1','-nodes','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,stderr=subprocess.DEVNULL)
 gateway=secrets.token_hex(32)
 class Proxy(http.server.BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def do_GET(self):
   c=http.client.HTTPConnection('127.0.0.1',3000,timeout=10)
   headers=dict(self.headers);headers.update({'X-Patchplan-Gateway':gateway,'X-Patchplan-User':'pilot-admin','X-Patchplan-Role':'admin'})
   c.request(self.command,self.path,body=self.rfile.read(int(self.headers.get('Content-Length',0))),headers=headers)
   r=c.getresponse();data=r.read();self.send_response(r.status)
   for k,v in r.getheaders():
    if k.lower() not in ('transfer-encoding','connection','content-length','server','date'):self.send_header(k,v)
   self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data);c.close()
  do_POST=do_GET
  do_PUT=do_GET
 proxy=http.server.ThreadingHTTPServer(('127.0.0.1',18443),Proxy)
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);proxy.socket=ctx.wrap_socket(proxy.socket,server_side=True)
 threading.Thread(target=proxy.serve_forever,daemon=True).start()
 (d/'policy.json').write_text(json.dumps({'dnsEnrollment':True,'contactThreshold':72,'restrict':True,'teams':[{'user':'sam','team':'QA'}]}))
 proc=subprocess.Popen(['node','server.mjs'],env=dict(os.environ,PATCHPLAN_GATEWAY_SECRET=gateway,PATCHPLAN_DATA_DIR=str(d),PATCHPLAN_TIMEZONE='Etc/UTC',PATCHPLAN_SECURITY_MODE='enterprise',PATCHPLAN_ORIGIN=base,PATCHPLAN_AGENT_ORIGIN=base,PATCHPLAN_SERVER_POLICY_FILE=str(d/'policy.json')))
 try:
  time.sleep(1)
  with sync_playwright() as pw:
   b=pw.chromium.launch(**({'executable_path':os.environ['PATCHPLAN_TEST_CHROMIUM']} if os.environ.get('PATCHPLAN_TEST_CHROMIUM') else {}),args=['--no-sandbox','--disable-gpu'])
   page=b.new_page(ignore_https_errors=True)
   page.set_default_timeout(7000)
   errors=[]
   page.on('pageerror',lambda e: errors.append(str(e)))
   page.goto(base+'/#hosts')
   page.locator('[data-action="host-new"]').first.click()
   for k,v in [('name','pilot.example.org'),('site','HQ'),('env','Test'),('group','VM')]:page.locator('dialog [name="'+k+'"]').fill(v)
   page.locator('dialog button[type=submit]').click()
   page.get_by_role('heading',name='Register agent · pilot.example.org').wait_for()
   assert page.locator('dialog [name=identity]').input_value()=='dns'
   assert not page.locator('dialog [name=fingerprint]').is_visible()
   page.locator('dialog button[type=submit]').click()
   page.get_by_role('heading',name='One-time enrollment code').wait_for()
   assert page.locator('dialog [name=token]').input_value().startswith('enroll-')
   assert 'patchplan-agent register --auto' in page.locator('dialog').inner_text()
   page.goto(base+'/settings?tab=access')
   page.locator('input[name=restrict]').wait_for()
   assert page.locator('input[name=restrict]').is_checked()
   assert page.locator('input[name=restrict]').is_disabled()
   assert not page.get_by_role('button',name='Save policies').is_visible()
   page.goto(base+'/settings?tab=general')
   assert '72 hours' in page.locator('#general').inner_text()
   assert not errors,errors
   print('Browser: Add host → DNS-bound enrollment code; immutable policy and custom contact threshold passed')
   b.close()
 finally:proc.terminate();proc.wait();proxy.shutdown()
