// HTML de las ventanas (popup flotante y configuración).

const BASE: &str = r#"
:root{color-scheme:light dark;--fg:#1d1d1f;--mut:#6e6e73;--bg:rgba(246,246,248,.96);--btn:rgba(0,0,0,.06);--bd:rgba(0,0,0,.12);--ac:#0a84ff}
@media(prefers-color-scheme:dark){:root{--fg:#f5f5f7;--mut:#a1a1a6;--bg:rgba(40,40,44,.96);--btn:rgba(255,255,255,.1);--bd:rgba(255,255,255,.16)}}
*{box-sizing:border-box;-webkit-user-select:none;user-select:none}
body{margin:0;font:13px -apple-system,BlinkMacSystemFont,sans-serif;color:var(--fg);background:transparent}
button,input{font:inherit;color:inherit}
button{width:100%;padding:8px 10px;border:0;border-radius:8px;background:var(--btn);cursor:default}
button:active{opacity:.7}
button.p{background:var(--ac);color:#fff;font-weight:600}
input{width:100%;padding:7px 9px;border-radius:8px;border:1px solid var(--bd);background:transparent;-webkit-user-select:text;user-select:text;outline:none}
input:focus{border-color:var(--ac)}
.mut{color:var(--mut)}
"#;

pub fn popup(name: &str, port: u16, host: &str) -> String {
    // name y host solo contienen [a-z0-9.-] (ver detect/config), no necesitan escape.
    format!(
        r#"<!doctype html><meta charset=utf-8><style>{BASE}
body{{padding:12px}}
.card{{background:var(--bg);border:1px solid var(--bd);border-radius:14px;padding:14px;box-shadow:0 8px 28px rgba(0,0,0,.28);height:100%;display:flex;flex-direction:column;gap:8px;position:relative}}
h1{{margin:0;font-size:13px;font-weight:600}}
.x{{position:absolute;top:8px;right:8px;width:22px;height:22px;padding:0;background:none;color:var(--mut);font-size:16px;line-height:1}}
.row{{display:flex;gap:6px}}.row button{{width:auto}}
</style>
<div class=card>
<button class=x onclick="send('close')">×</button>
<h1>Nuevo servidor detectado</h1>
<div class=mut>{name} · puerto {port}</div>
<button class=p onclick="send('open')">Abrir en https://{host}</button>
<div id=slot><button onclick="custom()">Abrir en URL personalizada</button></div>
<button onclick="send('ignore')">No volver a preguntar</button>
</div>
<script>
const send=m=>window.ipc.postMessage(m);
function custom(){{
  slot.innerHTML='<div class=row><input id=h placeholder="mi-app.test"><button style="width:70px" onclick="go()">Abrir</button></div>';
  h.focus();h.onkeydown=e=>{{if(e.key==='Enter')go();if(e.key==='Escape')send('close')}};
}}
function go(){{send('custom:'+h.value)}}
function bad(){{h.style.borderColor='#ff453a'}}
</script>"#
    )
}

pub fn settings(tld: &str, ignored: &[String]) -> String {
    let state = serde_json::json!({ "tld": tld, "ignored": ignored }).to_string().replace('<', "\\u003c");
    format!(
        r#"<!doctype html><meta charset=utf-8><style>{BASE}
body{{padding:20px;background:var(--bg)}}
h2{{margin:18px 0 6px;font-size:13px}}
.row{{display:flex;gap:8px;align-items:center}}.row button{{width:auto}}
.pre{{white-space:nowrap}}
ul{{list-style:none;padding:0;margin:0}}li{{display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--bd)}}
li button{{width:auto;padding:3px 8px}}
</style>
<h2 style="margin-top:0">Dominio de nivel superior (TLD)</h2>
<div class=row><span class=pre>https://proyecto.</span><input id=tld maxlength=24><button onclick="send('tld:'+tld.value)">Guardar</button></div>
<p class=mut id=msg>Los hosts activos conservan su dominio hasta que se cierre el puerto.</p>
<h2>Proyectos ignorados</h2>
<ul id=ign></ul>
<script>
const send=m=>window.ipc.postMessage(m);
function render(s){{
  tld.value=s.tld;
  ign.innerHTML=s.ignored.length?'':'<li class=mut>Ninguno</li>';
  s.ignored.forEach(n=>{{const li=document.createElement('li');li.textContent=n;
    const b=document.createElement('button');b.textContent='Volver a preguntar';b.onclick=()=>send('unignore:'+n);li.append(b);ign.append(li)}});
}}
function bad(){{tld.style.borderColor='#ff453a'}}
render({state});
</script>"#
    )
}
