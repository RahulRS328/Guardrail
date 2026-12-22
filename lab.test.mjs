import test from 'node:test'
import assert from 'node:assert/strict'
import {start} from './app.mjs'

test('role boundaries, assessment history and scoped XML evidence',async t=>{
  const {server,origin}=await start('demo',0,':memory:',{analyst:'test-A',reviewer:'test-R'})
  t.after(()=>server.close())
  let cookie=''
  const post=(path,body='')=>fetch(origin+path,{method:'POST',headers:{cookie,origin},body})
  const get=path=>fetch(origin+path,{headers:{cookie}})
  async function login(name,password) {
    const res=await post('/login',JSON.stringify({name,password}))
    assert.equal(res.status,200)
    cookie=res.headers.get('set-cookie').split(';')[0]
  }
  assert.equal((await get('/runs')).status,401)
  assert.equal((await post('/login','{}')).status,401)
  await login('reviewer','test-R')
  assert.equal((await post('/runs')).status,403)
  assert.equal((await post('/runs/1/burp')).status,403)
  assert.equal((await get('/runs/1/pdf')).headers.get('content-type'),'application/pdf')
  await login('analyst','test-A')
  const report=await (await post('/runs')).json()
  assert.equal(report.id,2)
  assert.equal(report.findings.length,8)
  assert.equal(report.findings.filter(f=>f.before.pass).length,2)
  assert.ok(report.findings.every(f=>f.after.pass && f.owasp))
  assert.deepEqual(report.evidence.hardened['/account'].body,{displayName:'Sam',plan:'Starter'})
  assert.equal(report.evidence.baseline['/account'].headers['cache-control'],'private, max-age=60')
  assert.equal(report.evidence.hardened['/account'].headers['cache-control'],'no-store')
  const raw='HTTP/1.1 200 OK\r\nSet-Cookie: private-value\r\nCache-Control: no-store\r\n\r\n{}'
  const xml='<items><item><method>GET</method><url>'+origin+'/baseline/account</url><response base64="true">'+Buffer.from(raw).toString('base64')+'</response></item></items>'
  assert.equal((await post('/runs/2/burp',xml.replace('/baseline','/elsewhere'))).status,400)
  const result=await (await post('/runs/2/burp',xml)).json()
  assert.deepEqual(result.burp.responses[0].differences,['cache-control'])
  assert.ok(!JSON.stringify(result).includes('private-value'))
  assert.equal((await post('/runs/2/burp',xml)).status,409)
  assert.equal((await (await get('/runs')).json()).length,2)
  await post('/logout')
  assert.equal((await get('/runs/2')).status,401)
})
