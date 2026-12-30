# Makes docs.html from docs.md and the page frame in index.html, and the charts in both. Run it from the top folder: python3 site/build.py
import re,html
# The medians of all rounds, from the output of bench/run.sh.
import collections,json,statistics
DATA='bench/history/2026-12-29.jsonl'
REST='bench/history/2026-12-29-rest.jsonl'
H2='bench/history/2026-12-29-h2.jsonl'
SERVERS=['pleb-gateway','nginx','traefik']
SHOWN={'pleb-gateway':'pleb-gateway','nginx':'nginx','traefik':'Traefik'}
NAMES={'keep/11':'11-byte answers','keep/1024':'1 KB answers','keep/102400':'100 KB answers','post/1024':'1 KB uploads','post/102400':'100 KB uploads','new/11':'a new connection each time'}
def read(path):
    out=collections.defaultdict(list)
    for l in open(path):
        r=json.loads(l); out[r['Test'],r['Name']].append(r)
    return out
runs,rest,two=read(DATA),read(REST),read(H2)
TESTS=list(dict.fromkeys(t for t,_ in runs))
TESTS2=list(dict.fromkeys(t for t,_ in two))
runs.update(two)
def median(test,server,key): return statistics.median(r[key] for r in runs[test,server])
def test_title(test):
    scheme,kind,conns,*at_once=test.split(); n=int(conns[1:]); m=int(at_once[0][1:]) if at_once else 1
    return f'{"HTTP/2" if scheme=="h2" else scheme.upper()}, {NAMES[kind]}', f'{n:,} connection'+'s'*(n>1)+(f', {m} requests at once on each' if m>1 else '')
# Bars for one test, on a scale of their own that starts at 0.
def bars(name,note,values,unit,more=None):
    top=max(values.values()); out=''
    for s,v in values.items():
        tip=f'{SHOWN[s]}: {v:,.2f} {unit}' if unit=='vCPUs' else f'{SHOWN[s]}: {v:,.0f} {unit}'+(f', {more[s]:,.0f} for each second of processor time' if more else '')
        shown=f'{v:,.2f}' if unit=='vCPUs' else f'{v:,.0f}'
        out+=f'<div class="row{" ours" if s=="pleb-gateway" else ""}" title="{tip}"><span class="who">{SHOWN[s]}</span><span class="track"><span class="fill" style="width:{100*v/top:.1f}%"></span><span class="value">{shown}{" MB" if unit=="MB" else ""}</span></span></div>'
    return f'<div class="chart"><h3>{name}</h3><p>{note}</p><div class="bars" role="img" aria-label="{name}, {note}: '+', '.join(f'{SHOWN[s]} {v:,.2f} {unit}' if unit=='vCPUs' else f'{SHOWN[s]} {v:,.0f} {unit}' for s,v in values.items())+f'">{out}</div></div>'
def chart(test):
    a,b=test_title(test); return bars(a,b,{s:median(test,s,'RPS') for s in SERVERS},'requests a second',{s:median(test,s,'PerCPU') for s in SERVERS})
def cost():
    at=lambda scheme,key:{s:statistics.median(r[key] for r in rest[f'{scheme} api/10000 x100',s]) for s in SERVERS}
    return '<div class="charts two">'+'\n'.join([bars('Processors, HTTPS','vCPUs busy, less is better',at('https','CPUs'),'vCPUs'),bars('Memory, HTTPS','less is better',at('https','MB'),'MB'),
        bars('Processors, plain HTTP','vCPUs busy, less is better',at('http','CPUs'),'vCPUs'),bars('Memory, plain HTTP','less is better',at('http','MB'),'MB')])+'</div>'
def speed():
    out='<div class="charts two">'+'\n'.join(chart(t) for t in TESTS)+'</div>\n<h3>HTTP/2, over TLS</h3>\n<div class="charts two">'+'\n'.join(chart(t) for t in TESTS2)+'</div>\n'
    out+='<details><summary>The same as a table, with requests per second of processor time</summary><div class="table"><table class="numbers"><thead><tr><th>Test</th>'+''.join(f'<th>{SHOWN[s]}</th><th>per CPU s</th>' for s in SERVERS)+'</tr></thead><tbody>\n'
    for t in TESTS+TESTS2: out+=f'<tr><td>{", ".join(test_title(t))}</td>'+''.join(f'<td>{median(t,s,"RPS"):,.0f}</td><td>{median(t,s,"PerCPU"):,.0f}</td>' for s in SERVERS)+'</tr>\n'
    return out+'</tbody></table></div></details>'
def md(t):
    t=html.escape(t,quote=False); t=re.sub(r'`([^`]+)`',r'<code>\1</code>',t); t=re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',t)
    return re.sub(r'\[([^\]]+)\]\(([^)]+)\)',r'<a class="link" href="\2">\1</a>',t)
SRC=open('site/docs.md').read()
nav=[];body=[];L=SRC.split('\n');i=0
def slug(t): return re.sub(r'[^a-z0-9]+','-',t.lower()).strip('-')
while i<len(L):
    l=L[i]
    if l.startswith('@@ '): nav.append(f'<p>{l[3:]}</p>')
    elif l.startswith('# '): body.append(f'<h1>{md(l[2:])}</h1>')
    elif l.startswith('## '):
        t,_,short=l[3:].partition(' | '); nav.append(f'<a href="#{slug(short or t)}">{short or t}</a>'); body.append(f'<h2 id="{slug(short or t)}">{md(t)}</h2>')
    elif l.startswith('### '): body.append(f'<h3>{md(l[4:])}</h3>')
    elif l.startswith('```'):
        lang,_,title=l[3:].partition(' '); j=i+1
        while L[j]!='```': j+=1
        code=html.escape('\n'.join(L[i+1:j]),quote=False); bar=f'<div class="bar"><span>{title}</span></div>' if title else ''
        body.append(f'<div class="panel">{bar}<pre><code class="{lang}">{code}</code></pre></div>'); i=j
    elif l.startswith('| '):
        j=i; T=[]
        while j<len(L) and L[j].startswith('|'): T.append([c.strip() for c in L[j].strip().strip('|').split('|')]); j+=1
        h=''.join(f'<th>{md(c)}</th>' for c in T[0]); r='\n'.join('<tr>'+''.join(f'<td>{md(c)}</td>' for c in x)+'</tr>' for x in T[2:])
        body.append(f'<div class="table"><table><thead><tr>{h}</tr></thead><tbody>\n{r}\n</tbody></table></div>'); i=j-1
    elif l.startswith('- '):
        j=i; it=[]
        while j<len(L) and L[j].startswith('- '): it.append(f'<li>{md(L[j][2:])}</li>'); j+=1
        body.append('<ul>\n'+'\n'.join(it)+'\n</ul>'); i=j-1
    elif l.startswith('! '): body.append(f'<p class="notice">{md(l[2:])}</p>')
    elif l=='{{speed}}': body.append(speed())
    elif l=='{{cost}}': body.append(cost())
    elif l.strip(): body.append(f'<p>{md(l)}</p>')
    i+=1
idx=open('site/index.html').read()
HOME=['https keep/11 x128','https keep/102400 x32','https new/11 x32','http keep/11 x128','http keep/11 x1000','http new/11 x32','h2 keep/11 x128 m1','h2 keep/11 x128 m10','h2 keep/102400 x32 m4']
a,b=idx.index('<!-- charts -->'),idx.index('<!-- /charts -->')
idx=idx[:a]+'<!-- charts -->\n<div class="charts">'+'\n'.join(chart(t) for t in HOME)+'</div>\n'+idx[b:]
a,b=idx.index('<!-- cost -->'),idx.index('<!-- /cost -->')
idx=idx[:a]+'<!-- cost -->\n'+cost()+'\n'+idx[b:]
open('site/index.html','w').write(idx)
head=idx[:idx.index('<body>')].replace('<title>pleb-gateway: an HTTP gateway written in Pleb</title>','<title>pleb-gateway docs</title>').replace('An HTTP gateway and Kubernetes ingress written entirely in Pleb, with routing, health checks, retries, metrics and TLS 1.3.','How to install, configure and run pleb-gateway.')
top=idx[idx.index('<body>'):idx.index('<main')].replace('href="docs.html"','href="docs.html" aria-current="page"').replace('#speed','index.html#speed')
foot=idx[idx.index('<footer>'):]
open('site/docs.html','w').write(head+top+'<div class="wrap docs">\n<aside class="side"><nav aria-label="Docs">\n'+'\n'.join(nav)+'\n</nav></aside>\n<main class="text" id="main">\n'+'\n'.join(body)+'\n</main>\n</div>\n\n'+foot)
