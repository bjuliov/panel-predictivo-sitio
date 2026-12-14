// =====================================================================
// Acceso 1405 · bloque común de ingreso (portal, monitor de prensa y biblioteca)
// Mismo archivo en los tres sitios: si se corrige aquí, se copia igual a los otros.
//
// Variables (Cloudflare > Workers > <sitio> > Settings > Variables and Secrets):
//   AUTH_MODO      "clave"  -> portada propia con USUARIO/CLAVE (como hasta hoy; valor por defecto)
//                  "ambos"  -> vale Cloudflare Access o la clave (transición)
//                  "access" -> solo Cloudflare Access (la clave deja de servir)
//   ACCESS_EQUIPO  nombre del equipo de Zero Trust: <equipo>.cloudflareaccess.com
//   ACCESS_AUD     etiqueta "Application Audience (AUD)" de la aplicación Access de este sitio
//                  (se pueden poner varias separadas por coma)
//   USUARIO, CLAVE secretos de la portada propia (modos "clave" y "ambos")
//   PORTAL_TOKEN   secreto compartido para que el portal lea /estado.json sin sesión (opcional)
// =====================================================================

export const COOKIE = "monitor1405";
const HORAS = 12;
const enc = new TextEncoder();

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const desdeB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const json = (bytes) => JSON.parse(new TextDecoder().decode(bytes));

export const modo = (env) => {
  const m = String(env.AUTH_MODO || "clave").trim().toLowerCase();
  return ["clave", "ambos", "access"].includes(m) ? m : "clave";
};

// ---------------------------------------------------------------- clave propia (cookie firmada)
async function firma(env, texto) {
  const k = await crypto.subtle.importKey("raw", enc.encode(`${env.USUARIO}:${env.CLAVE}:monitor1405`),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", k, enc.encode(texto)));
}
function leerCookie(request, nombre) {
  const m = (request.headers.get("Cookie") || "").match(new RegExp(`(?:^|;\\s*)${nombre}=([^;]+)`));
  return m ? m[1] : "";
}
async function sesionClave(request, env) {
  if (!env.USUARIO || !env.CLAVE) return false;
  const m = leerCookie(request, COOKIE).match(/^([0-9]+)\.([A-Za-z0-9_-]+)$/);
  if (!m || Number(m[1]) < Date.now()) return false;
  return (await firma(env, m[1])) === m[2];
}

// ---------------------------------------------------------------- Cloudflare Access (JWT RS256)
let CERTS = { equipo: "", t: 0, llaves: [] };
async function llaves(env, forzar = false) {
  if (!forzar && CERTS.equipo === env.ACCESS_EQUIPO && Date.now() - CERTS.t < 3600e3 && CERTS.llaves.length) return CERTS.llaves;
  const r = await fetch(`https://${env.ACCESS_EQUIPO}.cloudflareaccess.com/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error("certs " + r.status);
  const j = await r.json();
  CERTS = { equipo: env.ACCESS_EQUIPO, t: Date.now(), llaves: j.keys || [] };
  return CERTS.llaves;
}
async function identidadAccess(request, env) {
  if (!env.ACCESS_EQUIPO || !env.ACCESS_AUD) return null;
  const token = request.headers.get("Cf-Access-Jwt-Assertion") || leerCookie(request, "CF_Authorization");
  const partes = (token || "").split(".");
  if (partes.length !== 3) return null;
  try {
    const [h, p, s] = partes;
    const cab = json(desdeB64url(h));
    const d = json(desdeB64url(p));
    if (cab.alg !== "RS256") return null;
    let jwk = (await llaves(env)).find((k) => k.kid === cab.kid);
    if (!jwk) jwk = (await llaves(env, true)).find((k) => k.kid === cab.kid);  // rotación de llaves
    if (!jwk) return null;
    const k = await crypto.subtle.importKey("jwk", { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", k, desdeB64url(s), enc.encode(`${h}.${p}`)))) return null;
    const ahora = Date.now() / 1000;
    if (!d.exp || d.exp < ahora - 30 || (d.nbf && d.nbf > ahora + 30)) return null;
    if (d.iss !== `https://${env.ACCESS_EQUIPO}.cloudflareaccess.com`) return null;
    const permitidas = String(env.ACCESS_AUD).split(",").map((x) => x.trim()).filter(Boolean);
    const auds = Array.isArray(d.aud) ? d.aud : [d.aud];
    if (!auds.some((a) => permitidas.includes(a))) return null;
    return { email: String(d.email || "").toLowerCase(), via: "access" };
  } catch (e) {
    return null;  // token mal formado o certs inaccesibles: se niega (falla cerrado)
  }
}

// ---------------------------------------------------------------- quién está pidiendo
export async function quienEs(request, env) {
  const m = modo(env);
  if (m !== "clave") {
    const a = await identidadAccess(request, env);
    if (a) return a;
  }
  if (m !== "access" && (await sesionClave(request, env))) return { email: "", via: "clave" };
  return null;
}

// Lectura interna del portal (Service Binding): solo con el secreto compartido.
export function esInterna(request, env) {
  const t = request.headers.get("X-Portal-Token") || "";
  return !!env.PORTAL_TOKEN && t.length === env.PORTAL_TOKEN.length && t === env.PORTAL_TOKEN;
}

// ---------------------------------------------------------------- respuestas comunes
export const redirigir = (url, extra = {}) =>
  new Response(null, { status: 303, headers: { Location: url, "Cache-Control": "no-store", ...extra } });

const destinoSeguro = (r, porDefecto) =>
  (r && r.startsWith("/") && !r.startsWith("//") && !r.startsWith("/acceso")) ? r : porDefecto;

const PAGINA_SIN_ACCESO = `<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow">
<title>Observatorio de Seguridad · 1405</title><style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F6F3EE;
font-family:"Avenir Next LT Pro","Avenir Next",Avenir,"Nunito Sans","Segoe UI",system-ui,sans-serif;color:#2b2d30;padding:24px}
.t{max-width:420px;background:#fff;border-radius:24px;padding:36px 32px;box-shadow:0 18px 50px rgba(17,20,24,.10)}
.s{color:#E95E38;font-size:14px;margin:0 0 6px}h1{font-size:24px;margin:0 0 10px}p{color:#6D6E71;line-height:1.55;margin:0}
</style></head><body><main class="t"><p class="s">1405 │ Observatorio de Seguridad</p>
<h1>Este sitio necesita tu ingreso institucional</h1>
<p>Entra desde el portal del Observatorio con tu correo. Si el problema sigue, escribe al Observatorio de Seguridad.</p>
</main></body></html>`;

// Maneja /salir y /acceso/. Devuelve una Response o null si la ruta no es de ingreso.
//   opciones.inicio  -> a dónde llevar tras ingresar (p. ej. "/visualizador.html")
//   opciones.assets  -> env.ASSETS (sirve la portada /acceso/)
export async function rutasDeIngreso(request, env, opciones) {
  const url = new URL(request.url);
  const m = modo(env);
  const borrar = `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

  if (url.pathname === "/salir") {
    const fuera = (m !== "clave" && env.ACCESS_EQUIPO)
      ? `https://${env.ACCESS_EQUIPO}.cloudflareaccess.com/cdn-cgi/access/logout`  // cierra todos los sitios
      : "/acceso/";
    return redirigir(fuera, { "Set-Cookie": borrar });
  }
  if (url.pathname !== "/acceso" && !url.pathname.startsWith("/acceso/")) return null;

  if (m === "access") return redirigir(opciones.inicio);  // sin portada propia
  if (!env.USUARIO || !env.CLAVE) {
    return m === "clave" ? new Response("Falta configurar USUARIO y CLAVE en Cloudflare.", { status: 503 })
                         : redirigir(opciones.inicio);
  }
  if (request.method === "POST") {
    const f = await request.formData();
    const r = destinoSeguro(String(f.get("r") || ""), opciones.inicio);
    if (String(f.get("usuario") || "").trim().toLowerCase() === String(env.USUARIO).toLowerCase() && String(f.get("clave") || "") === env.CLAVE) {
      const exp = String(Date.now() + HORAS * 3600 * 1000);
      return redirigir(r, { "Set-Cookie": `${COOKIE}=${exp}.${await firma(env, exp)}; Path=/; Max-Age=${HORAS * 3600}; HttpOnly; Secure; SameSite=Lax` });
    }
    await new Promise((ok) => setTimeout(ok, 800));  // frena intentos repetidos
    return redirigir(`/acceso/?e=1&r=${encodeURIComponent(r)}`);
  }
  if ((await quienEs(request, env)) && url.pathname === "/acceso/" && !url.searchParams.has("e")) {
    return redirigir(destinoSeguro(url.searchParams.get("r"), opciones.inicio));
  }
  return opciones.assets.fetch(request);  // portada pública (solo bienvenida y formulario)
}

// Respuesta para quien no tiene ingreso válido.
export function sinIngreso(request, env) {
  const url = new URL(request.url);
  if (modo(env) === "access") {
    return new Response(PAGINA_SIN_ACCESO, { status: 403, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  }
  if (url.pathname.startsWith("/api/")) {
    return new Response(JSON.stringify({ error: "sin sesión" }), { status: 401, headers: { "Content-Type": "application/json" } });
  }
  return redirigir(`/acceso/?r=${encodeURIComponent(url.pathname + url.search)}`);
}

// Encabezados de privacidad para todo lo servido tras el ingreso.
export function privado(resp) {
  const r = new Response(resp.body, resp);
  r.headers.set("X-Robots-Tag", "noindex, nofollow");
  r.headers.set("Cache-Control", "private, no-store");
  r.headers.set("Referrer-Policy", "same-origin");
  r.headers.set("X-Content-Type-Options", "nosniff");
  return r;
}
