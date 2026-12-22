import { SaxesParser } from 'saxes'
import { createHash } from 'node:crypto'

// Keep only known lab attributes. Never persist raw traffic.
export function readBurp(xml, report) {
  const parser = new SaxesParser()
  const stack = []
  let item
  let encoded
  let items = 0
  const matches = new Map()
  parser.on('opentag', tag => {
    stack.push(tag.name)
    if (stack.length === 1 && tag.name !== 'items') throw Error('Expected Burp items')
    if (stack.length === 2 && tag.name === 'item') {
      items++
      item = {url:'',method:'',response:''}
    }
    if (stack.length === 3 && tag.name === 'response') encoded = tag.attributes.base64 === 'true'
  })
  function append(text) {
    const field = stack.at(-1)
    if (item && stack.length === 3 && Object.hasOwn(item, field)) item[field] += text
  }
  parser.on('text', append)
  parser.on('cdata', append)
  parser.on('closetag', () => {
    if (stack.length === 2 && item) {
      const raw = encoded ? Buffer.from(item.response, 'base64').toString() : item.response
      const code = raw.match(/^HTTP\/[\d.]+ (\d{3})\b/)?.[1]
      for (const [profile, routes] of Object.entries(report.evidence)) {
        for (const [path, expected] of Object.entries(routes)) {
          const route = '/' + profile + path
          if (item.url.trim() !== report.origin + route || item.method.trim() !== 'GET' || !code) continue
          const headers = raw.split(/\r?\n\r?\n/)[0].split(/\r?\n/).slice(1)
          const differences = []
          if (+code !== expected.status) differences.push('status')
          for (const key of ['cache-control','content-security-policy','permissions-policy','referrer-policy','x-content-type-options']) {
            const values = headers.filter(line => line.toLowerCase().startsWith(key + ':'))
            if (values.length > 1 || values[0]?.slice(key.length + 1).trim() !== expected.headers[key]) differences.push(key)
          }
          matches.set(route, {route, status:+code, differences, sha256:createHash('sha256').update(raw).digest('hex')})
        }
      }
      item = undefined
    }
    stack.pop()
  })
  parser.write(xml).close()
  if (!matches.size) throw Error('No lab responses')
  return {time:new Date().toISOString(), items, responses:[...matches.values()]}
}
