// Panel predictivo del Observatorio 1405 · espacio de trabajo con datos ficticios.
// Sirve la maqueta del panel de riesgo (con el geoagente) y la página del proyecto.
// El ingreso lo resuelve acceso_1405.js, igual que en el portal, el monitor y la biblioteca.
//
// Variables y secretos (Cloudflare > Workers > panel-predictivo-sitio > Settings > Variables and Secrets):
//   Ingreso igual al del portal (ver GUIA_INGRESO.md):
//   AUTH_MODO            "access" = solo correo institucional con código (Cloudflare Access). "clave" o "ambos" para transición.
//   ACCESS_EQUIPO        observatorio1405
//   ACCESS_AUD           etiqueta AUD de la aplicación Access de este Worker
//   CORREOS_PERMITIDOS   lista cerrada de correos, separados por coma. Segundo control además de la política de Access.
//   USUARIO, CLAVE       solo si AUTH_MODO es "clave" o "ambos".
//   ANTHROPIC_API_KEY    opcional. Si existe, el geoagente interpreta los pedidos con Claude;
//                        si no, usa sus reglas locales (la página funciona igual).
//   IA_MODELO            opcional. Modelo de Claude (por defecto claude-haiku-5-5).
//
// Regla: al modelo de lenguaje solo viajan el pedido escrito y cifras agregadas y ficticias de la maqueta.
import { quienEs, rutasDeIngreso, sinIngreso, privado } from "./acceso_1405.js";

const MODELO = "claude-haiku-5-5";
const MAX_PEDIDO = 12000;      // caracteres por llamada
const SISTEMA =
  "Trabajas dentro de la maqueta del panel de riesgo del Observatorio de Seguridad de Lo Barnechea. " +
  "Todas las cifras son ficticias. Analizas lugares y hechos, nunca personas. Responde en español de Chile.";

const VERSION = "2026-12-15";
// Toma solo lo que parece un correo: tolera comas, espacios, saltos de línea, comillas o acentos graves pegados.
const listaCorreos = (env) => String(env.CORREOS_PERMITIDOS || "").toLowerCase().match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/g) || [];

function correoPermitido(yo, env) {
  const lista = listaCorreos(env);
  if (!lista.length || yo.via !== "access") return true;  // sin lista, o ingreso con la clave del equipo
  return lista.includes(String(yo.email || "").toLowerCase());
}

function noAutorizado(yo, env) {
  // Diagnóstico para quien administra: cuántos correos reconoce la variable, enmascarados.
  const lista = listaCorreos(env).map((c) => c.replace(/^(.)[^@]*(.)@/, "$1***$2@"));
  const crudo = String(env.CORREOS_PERMITIDOS || "");
  const correo = String(yo.email || "").replace(/[<>&"]/g, "");
  return new Response(`<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Panel predictivo · 1405</title><style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F6F3EE;padding:24px;
font-family:"Avenir Next LT Pro","Avenir Next",Avenir,"Nunito Sans","Segoe UI",system-ui,sans-serif;color:#2b2d30}
.t{max-width:440px;background:#fff;border-radius:24px;padding:36px 32px;box-shadow:0 18px 50px rgba(17,20,24,.10)}
.s{color:#E95E38;font-size:14px;margin:0 0 6px}h1{font-size:23px;margin:0 0 10px}p{color:#6D6E71;line-height:1.55;margin:0 0 14px}
a{color:#E95E38;font-weight:700}</style></head><body><main class="t"><p class="s">1405 │ Observatorio de Seguridad</p>
<h1>El panel predictivo es solo para el equipo del Observatorio</h1>
<p>Ingresaste como <b>${correo}</b>, que no está en la lista de acceso de este sitio.</p>
<p>Si necesitas entrar, escribe al Observatorio de Seguridad. <a href="/salir">Salir e ingresar con otro correo</a></p>
<details><summary style="cursor:pointer;color:#6D6E71;font-size:13px">Detalle para el administrador</summary><p style="font-size:13px">Versión ${VERSION}. La variable CORREOS_PERMITIDOS tiene ${crudo.length} caracteres y ${lista.length} correos reconocidos: ${lista.join(", ") || "ninguno"}.</p></details>
</main></body></html>`, { status: 403, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}

const respJSON = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });

// Extrae el primer objeto JSON de un texto (el modelo a veces lo envuelve en ```json).
function leerJSON(texto) {
  const a = texto.indexOf("{"), b = texto.lastIndexOf("}");
  if (a < 0 || b <= a) throw new Error("sin JSON");
  return JSON.parse(texto.slice(a, b + 1));
}

async function preguntarIA(request, env) {
  let cuerpo;
  try { cuerpo = await request.json(); } catch (e) { return respJSON({ error: "pedido mal formado" }, 400); }
  const pedido = String(cuerpo.prompt || "").slice(0, MAX_PEDIDO);
  if (!pedido) return respJSON({ error: "pedido vacío" }, 400);
  const comoJSON = !!cuerpo.json;
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify({
      model: env.IA_MODELO || MODELO,
      max_tokens: 1024,
      system: SISTEMA + (comoJSON ? " Responde solo con un objeto JSON válido, sin texto antes ni después." : ""),
      messages: [{ role: "user", content: pedido }],
    }),
  });
  if (!r.ok) return respJSON({ error: "el modelo no respondió", estado: r.status }, 502);
  const d = await r.json();
  const texto = (d.content || []).filter((c) => c.type === "text").map((c) => c.text).join("").trim();
  if (!comoJSON) return respJSON({ text: texto });
  try { return respJSON({ data: leerJSON(texto) }); } catch (e) { return respJSON({ error: "respuesta sin JSON" }, 502); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    const ingreso = await rutasDeIngreso(request, env, { inicio: "/", assets: env.ASSETS });
    if (ingreso) return ingreso;

    const yo = await quienEs(request, env);
    if (!yo) return sinIngreso(request, env);
    if (!correoPermitido(yo, env)) return noAutorizado(yo, env);

    if (url.pathname === "/api/yo") return respJSON(yo);

    if (url.pathname === "/api/ia/estado") return respJSON({ ok: !!env.ANTHROPIC_API_KEY, modelo: env.IA_MODELO || MODELO });
    if (url.pathname === "/api/ia") {
      if (request.method !== "POST") return respJSON({ error: "usar POST" }, 405);
      if (!env.ANTHROPIC_API_KEY) return respJSON({ error: "IA no configurada" }, 503);
      return preguntarIA(request, env);
    }

    return privado(await env.ASSETS.fetch(request));
  },
};
