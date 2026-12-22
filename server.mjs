import {readFileSync,existsSync,writeFileSync,mkdirSync} from 'node:fs'
import {randomBytes} from 'node:crypto'
import {start} from './app.mjs'

const directory = new URL('./.local/',import.meta.url)
mkdirSync(directory,{recursive:true})
const credentials = new URL('accounts.json',directory)
if (!existsSync(credentials)) {
  const secret = () => randomBytes(15).toString('base64url')
  writeFileSync(credentials,JSON.stringify({analyst:secret(),reviewer:secret()},null,2),{flag:'wx',mode:0o600})
}
const accounts=JSON.parse(readFileSync(credentials,'utf8'))
const html=readFileSync(new URL('./dist/index.html',import.meta.url),'utf8')
const {origin}=await start(html,4322,new URL('history.sqlite',directory),accounts)
console.log('Guardrail at '+origin+' | Local passwords in .local/accounts.json')
