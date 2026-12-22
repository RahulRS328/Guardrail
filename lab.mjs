const policy = {
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
}

export function demo(req, res, hardened) {
  if (hardened) {
    for (const [name, value] of Object.entries(policy)) res.setHeader(name, value)
  }
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  const prefix = hardened ? '/hardened' : '/baseline'
  if (req.url === prefix + '/account') {
    const account = { displayName: 'Sam', plan: 'Starter' }
    if (!hardened) account.internalNote = 'Synthetic test data'
    res.end(JSON.stringify(account))
  } else if (req.url === prefix + '/private') {
    res.writeHead(401).end('{"error":"Sign in required"}')
  } else {
    res.writeHead(404).end('{"error":"Resource unavailable"}')
  }
}

export async function assess(origin) {
  const findings = []
  async function collect(profile) {
    const evidence = {}
    for (const path of ['/account', '/private', '/missing']) {
      const response = await fetch(origin + '/' + profile + path, { redirect: 'error' })
      evidence[path] = {
        status: response.status,
        headers: Object.fromEntries(response.headers),
        body: await response.json()
      }
    }
    if (evidence['/account'].status !== 200) throw Error('Account fixture unavailable')
    return evidence
  }
  const baseline = await collect('baseline')
  const hardened = await collect('hardened')
  function check(title, priority, path, reason, fix, inspect) {
    const owasp = path === '/missing' ? 'A10' : path === '/private' || title === 'Response data minimization' ? 'A01' : 'A02'
    findings.push({title, priority, path, reason, fix, owasp,
      before: inspect(baseline[path]), after: inspect(hardened[path])})
  }
  const rules = [
    ['Content-Security-Policy', 'Content restrictions', 'Low', "A restrictive policy limits resources if a response is rendered as a document. This endpoint serves JSON.", "Deny resource loads, base URL changes and framing for this API."],
    ['X-Content-Type-Options', 'MIME type enforcement', 'Low', 'Browsers may interpret certain resources differently from their declared type.', 'Send nosniff with an accurate content type.'],
    ['Referrer-Policy', 'Referrer privacy', 'Low', 'Navigation from a document can disclose URL information.', 'Suppress the referrer for sensitive documents.'],
    ['Cache-Control', 'Account caching', 'Medium', 'Account data could be retained by a cache on a shared device.', 'Set no-store on personalized responses.'],
    ['Permissions-Policy', 'Device permissions', 'Info', 'This API has no use for camera, microphone or location. This is a document hardening precaution.', 'Disable all three features explicitly.']
  ]
  for (const [header, title, priority, reason, fix] of rules) {
    check(title, priority, '/account', reason, fix + ' Expected ' + header + ': ' + policy[header], response => {
      const value = response.headers[header.toLowerCase()]
      return { pass: value === policy[header], observed: header + ': ' + (value ?? 'absent') }
    })
  }
  check('Response data minimization', 'Medium', '/account', 'Internal support notes could reach clients. The sample contains only synthetic data.', 'Return only displayName and plan.', ({body}) => ({
    pass: Object.keys(body).sort().join() === 'displayName,plan', observed: JSON.stringify(body)
  }))
  check('Anonymous access', 'High', '/private', 'Private records require an authenticated session.', 'Require HTTP 401 for the anonymous request.', ({status}) => ({pass: status === 401, observed: 'HTTP ' + status}))
  check('Error disclosure', 'Low', '/missing', 'Detailed exceptions can reveal implementation details.', 'Return HTTP 404 with the generic error only.', ({status, body}) => ({
    pass: status === 404 && JSON.stringify(body) === '{"error":"Resource unavailable"}', observed: status + ' ' + JSON.stringify(body)
  }))
  return { time: new Date().toISOString(), origin, findings, evidence: {baseline, hardened} }
}
