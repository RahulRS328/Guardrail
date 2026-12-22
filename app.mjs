import {createServer} from 'node:http'
import {once} from 'node:events'
import {DatabaseSync} from 'node:sqlite'
import {randomBytes, timingSafeEqual, scryptSync} from 'node:crypto'
import {assess, demo} from './lab.mjs'
import {pdf} from './pdf.mjs'
import {readBurp} from './evidence.mjs'

const token = () => randomBytes(24).toString('hex')
export async function start(html,port,filename,accounts) {
  const db = new DatabaseSync(filename)
  db.exec('CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, data TEXT NOT NULL)')
  const sessions = new Map()
  const users = new Map()
  for (const [name,password] of Object.entries(accounts)) {
    const salt = token()
    users.set(name,{salt,hash:scryptSync(password,salt,32)})
  }
  const attempts = []
  const getRun = id => {
    const row = db.prepare('SELECT data FROM runs WHERE id=?').get(id)
    if (row) return {...JSON.parse(row.data),id}
  }
  async function run() {
    const report = await assess(origin)
    const id = db.prepare('INSERT INTO runs(data) VALUES (?)').run(JSON.stringify(report)).lastInsertRowid
    return {...report,id}
  }
  let example
  async function handle(req,res) {
    const send = (status,value,type='application/json') => {
      res.writeHead(status,{'Content-Type':type})
      res.end(type==='application/json'?JSON.stringify(value):value)
    }
    const path = req.url
    const post = req.method==='POST'
    res.setHeader('Cache-Control','no-store')
    res.setHeader('X-Content-Type-Options','nosniff')
    res.setHeader('Referrer-Policy','no-referrer')
    res.setHeader('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
    if (req.headers.host !== origin.slice(7)) return send(403,'Invalid host')
    if (!post && req.method!=='GET') return send(405,'GET or POST required')
    if (post && req.headers.origin!==origin) return send(403,'Invalid origin')
    if (!post && /^\/(baseline|hardened)\//.test(path)) {
      for (const name of res.getHeaderNames()) res.removeHeader(name)
      res.setHeader('Cache-Control','private, max-age=60')
      return demo(req,res,path.startsWith('/hardened/'))
    }
    if (!post && path==='/') return send(200,html,'text/html; charset=utf-8')
    const sid = req.headers.cookie?.match(/(?:^|; *)guardrail=([a-f0-9]{48})(?:;|$)/)?.[1]
    const session = sessions.get(sid)
    const role = session?.until > Date.now() ? session.role : null
    async function body(limit) {
      const chunks = []
      let length=0
      for await (const chunk of req) {
        length+=chunk.length
        if (length>limit) throw Error('Too large')
        chunks.push(chunk)
      }
      return Buffer.concat(chunks).toString()
    }
    if (post && path==='/login') {
      while (attempts.length && attempts[0]<Date.now()-60000) attempts.shift()
      if (attempts.length>=8) return send(429,'Try again in one minute.')
      attempts.push(Date.now())
      const {name,password}=JSON.parse(await body(1024))
      const user=users.get(name)
      if (!user || typeof password!=='string' || !timingSafeEqual(scryptSync(password,user.salt,32),user.hash)) return send(401,'Check account and password.')
      attempts.pop()
      sessions.delete(sid)
      for (const [id,s] of sessions) if (s.until<=Date.now()) sessions.delete(id)
      const id=token()
      sessions.set(id,{role:name,until:Date.now()+3600000})
      res.setHeader('Set-Cookie','guardrail='+id+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600')
      return send(200,name)
    }
    if (post && path==='/logout') {
      sessions.delete(sid)
      res.setHeader('Set-Cookie','guardrail=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
      return send(200,true)
    }
    if (!post && path==='/session') return send(200,{role,example:role?null:example})
    if (!role) return send(401,'Sign in to continue.')
    if (post && role!=='analyst') return send(403,'Analyst access required.')
    if (post && path==='/runs') return send(201,await run())
    if (!post && path==='/runs') {
      return send(200,db.prepare("SELECT id,json_extract(data,'$.time') AS time FROM runs ORDER BY id DESC").all())
    }
    const match = path.match(/^\/runs\/(\d+)(\/pdf|\/burp)?$/)
    const report = match && getRun(Number(match[1]))
    if (!report) return send(404,'Run unavailable.')
    if (!post && !match[2]) return send(200,report)
    if (!post && match[2]==='/pdf') {
      res.writeHead(200,{'Content-Type':'application/pdf','Content-Disposition':'attachment; filename="Guardrail-'+report.id+'.pdf"'})
      return pdf(report).pipe(res)
    }
    if (post && match[2]==='/burp') {
      const xml=await body(5*1024*1024)
      if (getRun(report.id).burp) return send(409,'Evidence already attached. Start another run.')
      try {report.burp=readBurp(xml,report)}
      catch {return send(400,'Choose Burp items XML containing local Guardrail GET responses for this port.')}
      db.prepare('UPDATE runs SET data=? WHERE id=?').run(JSON.stringify(report),report.id)
      return send(200,report)
    }
    send(405,'Unsupported operation.')
  }
  const server=createServer((req,res)=>handle(req,res).catch(()=>{
    if (!res.headersSent) res.writeHead(400,{'Content-Type':'application/json'})
    res.end('"Request failed. Check the input or retry."')
  }))
  server.on('close',()=>db.close())
  server.listen(port,'127.0.0.1')
  await once(server,'listening')
  const origin='http://127.0.0.1:'+server.address().port
  // Only the synthetic, unattached snapshot is visible before sign-in.
  example=getRun(1) || await run()
  delete example.burp
  return {server,origin}
}
