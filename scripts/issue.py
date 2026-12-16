import os
import ssl, urllib.request, json, http.cookiejar,sys
ctx=ssl.create_default_context(cafile="ca.pem")
ctx.load_cert_chain("agent.pem","agent.key")
op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def api(p,body=None):
 r=urllib.request.Request("https://pki.kipuka.localhost:18443/ca/rest/"+p,headers={'Content-Type':'application/json','Accept':'application/json'},data=None if body is None else json.dumps(body).encode())
 try:
  with op.open(r,timeout=12) as resp:
   data=resp.read()
   return json.loads(data or b'{}')
 except urllib.error.HTTPError as e:
  raise SystemExit(f"Dogtag API request failed with HTTP {e.code}") from e
api('account/login')
if len(sys.argv)>1:
 api('agent/certs/'+sys.argv[1]+'/revoke',{'Reason':'Unspecified','Nonce':api('agent/certs/'+sys.argv[1])['Nonce']})
 print('revocation submitted')
 sys.exit()
csr=open('server.csr').read()
res=api('certrequests',{'ProfileID':os.getenv('PROFILE','caServerCert'),'Renewal':False,'Input':[{'ClassID':'certReqInputImpl','Attribute':[{'name':'cert_request_type','Value':'pkcs10'},{'name':'cert_request','Value':csr}]},{'ClassID':'submitterInfoInputImpl','Attribute':[{'name':'requestor_name','Value':'Kipuka EST subsystem'}]}]})
entry=res['entries'][0]
rid=entry['requestId']
print(rid,entry['requestStatus'])
review=api('agent/certrequests/'+rid)
assert ''.join(csr.splitlines()[1:-1]) in ''.join(json.dumps(review).replace('\\n','').replace('\\r','').split())
api('agent/certrequests/'+rid+'/approve',review)
req=api('certrequests/'+rid)
print(req.get('requestStatus'),req.get('certId'))
crt=api('certs/'+req['certId'])
open('server.pem','w').write(crt.get('Encoded') or crt['encoded'])
