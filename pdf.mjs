import PDFDocument from 'pdfkit'

export function pdf(report) {
  const doc = new PDFDocument({size:'A4',margin:0,info:{Title:'Guardrail | Assessment ' + report.id}})
  const navy = '#10283e'
  const teal = '#00766c'
  function label(text,x,y,size=10,color=navy,bold=false,width=510) {
    doc.font(bold?'Helvetica-Bold':'Helvetica').fontSize(size).fillColor(color).text(String(text),x,y,{width})
  }
  function page(title,n) {
    if (n>1) doc.addPage()
    doc.rect(0,0,596,112).fill(navy)
    label('GUARDRAIL    /    APPLICATION SECURITY',40,26,10,'#66e2c7',true)
    label(title,40,55,25,'white',true)
    label('Run #'+report.id+'    /    '+report.time+'    /    '+report.origin,40,129,10)
    doc.rect(40,786,515,1).fill('#ccd8df')
    label('LOCAL LAB     /     Synthetic data                                      GUARDRAIL     /     '+n+' of 3',40,800,9)
  }
  page('Assessment summary',1)
  const count = key => report.findings.filter(f=>f[key].pass).length
  label('Baseline   '+count('before')+'/8       Hardened   '+count('after')+'/8',40,168,20,teal,true)
  label('Two API configurations were compared using six local GET requests. These checks cover selected controls only. Priorities reflect the lab scenario.',40,206,11)
  ;['Control','OWASP 2025','Priority','Before','After'].forEach((t,i)=>label(t,[40,245,345,425,500][i],265,10,teal,true))
  report.findings.forEach((f,i)=>{
    const y=292+i*34
    if (!(i%2)) doc.rect(35,y-8,525,30).fill('#eef5f6')
    ;[f.title,f.owasp,f.priority,f.before.pass?'Pass':'Fail',f.after.pass?'Pass':'Fail'].forEach((v,j)=>label(v,[40,245,345,425,500][j],y,10))
  })
  label('Interpretation',40,588,15,teal,true)
  label('A01 covers broken access control. A02 covers security misconfiguration. A10 covers mishandling of exceptional conditions. These mappings provide context and do not establish full Top 10 coverage.',40,615,11)
  label('Review account fields and caching first. Browser policy checks use exact expected values. Document policies have limited effect on JSON. Anonymous access covers a single route.',40,682,11)
  page('Evidence and remediation',2)
  report.findings.forEach((f,i)=>{
    const y=161+i*77
    label(f.title+'    /    GET '+f.path,40,y,11,teal,true)
    label('Before: '+f.before.observed,40,y+17,9)
    label('After: '+f.after.observed,40,y+31,9)
    label(f.fix.split(' Expected ')[0],40,y+46,9,navy,true)
  })
  page('Evidence register',3)
  label('Response comparison',40,170,16,teal,true)
  const capture=report.burp
  label(capture?'Imported '+capture.time+' from '+capture.items+' XML items.':'No Burp XML attached to this assessment.',40,201,11)
  label('Comparison covers HTTP status and five policy headers. The last matching GET response per route is shown. SHA-256 identifies the decoded response text. Raw traffic is excluded.',40,227,10)
  if (!capture) {
    label('Local requests recorded by Guardrail',40,302,14,teal,true)
    let y = 346
    for (const [profile,routes] of Object.entries(report.evidence)) {
      for (const [path,response] of Object.entries(routes)) {
        label('GET /'+profile+path,40,y,11,navy,true)
        label('HTTP '+response.status,250,y)
        label(response.headers['cache-control'],350,y)
        y+=37
      }
    }
    label('Independent review',40,612,14,teal,true)
    label('To compare a separate capture, attach a Burp items XML export to this run in the analyst view. Only responses for the six local URLs above qualify. Download the updated PDF to review any differences.',40,648,11)
  }
  capture?.responses.forEach((r,i)=>{
    const y=281+i*78
    label(r.route+'     HTTP '+r.status,40,y,11,teal,true)
    label(r.differences.length?'Differences: '+r.differences.join(', '):'Status and policy headers match',40,y+17,9)
    label(r.sha256,40,y+43,9)
  })
  doc.end()
  return doc
}

